"""Single-tenant signed statement source, colocated with enrolled identity history."""
from contextlib import contextmanager
import hashlib
import hmac
import json
import secrets
import re
import time
from uuid import UUID

from history_admission import HistoryAdmission, FORK_PREFIX, _record, _peer_inputs
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict, HistorySnapshot
from acl_service.infrastructure.authority_checkpoint import authority_digest


MAX_BYTES = 4 * 1024 * 1024
MAX_SQUAD_FIXTURES = 8
SQUAD_FIXTURE_SECONDS = 1800
SQUAD_WRITE_DRAIN_SECONDS = 10


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def has_owner_rotation(document, principals):
    return any(row['kind'] == 'owner-rotate' and row['record']['principal'] in principals
               for row in document.get('rows', ()) if isinstance(row, dict) and 'kind' in row)


def squad_fixture_binding(value, *, signup):
    required = {"id", "until", "role"} if signup else {"id", "until", "action"}
    if (not isinstance(value, dict) or set(value) != required
            or not isinstance(value["id"], str) or re.fullmatch(r"[0-9a-f]{64}", value["id"]) is None
            or type(value["until"]) is not int or value["until"] < 1
            or (value["role"] not in ("owner", "agent", "successor-agent") if signup
                else value["action"] not in ("retire", "finish"))):
        raise AdmissionRejected("invalid TEST Squad fixture")
    return value


def forum_update(value):
    keys = {"tenant", "forumId", "principal", "botId", "assignmentId", "sessionId",
            "taskId", "deliveryId", "sequence", "statementId", "signature", "status", "attestation"}
    if not isinstance(value, dict) or set(value) != keys:
        raise AdmissionRejected("invalid forum update fields")
    for field in ("botId", "assignmentId", "sessionId", "taskId", "deliveryId", "tenant"):
        value_id = value[field]
        try:
            if not isinstance(value_id, str) or str(UUID(value_id)) != value_id or UUID(value_id).int == 0:
                raise ValueError()
        except ValueError:
            raise AdmissionRejected("invalid forum update binding") from None
    for field, maximum in (("forumId", 256), ("principal", 129), ("statementId", 256), ("signature", 32768)):
        if not isinstance(value[field], str) or not 0 < len(value[field]) <= maximum:
            raise AdmissionRejected("invalid signed forum update")
    if not value["signature"].startswith("SEA") or type(value["sequence"]) is not int or not 0 < value["sequence"] <= 2**53 - 1:
        raise AdmissionRejected("invalid forum update sequence or signature")
    if not isinstance(value["attestation"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{128}", value["attestation"]):
        raise AdmissionRejected("forum update attestation required")
    if value["status"] not in ("completed", "failed"):
        raise AdmissionRejected("terminal forum status required")
    return json.loads(encoded(value))


class StatementSource:
    """Provision only for a new graph admitted exclusively by this source.

    All identity changes must use the same HistoryStore. One database belongs to one tenant; each scope fixes its forum.
    Runtime bindings require the independently stored authority checkpoint.
    """
    def __init__(self, store, tenant, *, clock=time.time, verifier=None):
        self.store, self.clock = store, clock
        self.tenant = str(UUID(tenant))
        self.production_ready = store.require_authority_checkpoint and verifier is None
        self.verifier = verifier or self._verify
        if getattr(store, "provisioned_statements", False):
            if store.tenant != self.tenant:
                raise AdmissionRejected("database belongs to another tenant")
            return
        with self.store._transaction(write=True) as db:
            db.execute("CREATE TABLE IF NOT EXISTS statement_tenant (id INTEGER PRIMARY KEY CHECK(id=1), tenant TEXT NOT NULL)")
            db.execute("INSERT OR IGNORE INTO statement_tenant VALUES(1,?)", (self.tenant,))
            if db.execute("SELECT tenant FROM statement_tenant WHERE id=1").fetchone() != (self.tenant,):
                raise AdmissionRejected("database belongs to another tenant")
            db.execute("""CREATE TABLE IF NOT EXISTS statement_scopes (
                scope TEXT PRIMARY KEY, revision INTEGER NOT NULL, nonce BLOB NOT NULL, document BLOB NOT NULL)""")

    row_field = "rows"

    def _guard(self, at, cancel):
        if type(at) is not int or at < 0 or int(self.clock()) != at:
            raise HistoryConflict("statement evaluation expired")
        cancel()

    def _accounts(self, db):
        size = db.execute("SELECT (SELECT COALESCE(SUM(length(genesis)),0) FROM history_accounts) + "
                          "(SELECT COALESCE(SUM(length(entry)),0) FROM history_entries)").fetchone()[0]
        if size > MAX_BYTES:
            raise AdmissionRejected("identity capacity")
        accounts = {principal: genesis for principal, genesis in db.execute(
            "SELECT principal,genesis FROM history_accounts ORDER BY principal")}
        if not 1 <= len(accounts) <= 64:
            raise AdmissionRejected("identity capacity")
        entries = {principal: [] for principal in accounts}
        for principal, row in db.execute("SELECT principal,entry FROM history_entries ORDER BY principal,revision"):
            if row.startswith(FORK_PREFIX):
                raise AdmissionRejected("frozen identity history")
            entries[principal].append(row)
        return {principal: HistorySnapshot(principal, genesis, tuple(entries[principal]))
                for principal, genesis in accounts.items()}

    @staticmethod
    def _fixture_accounts(doc):
        return {account["principal"]: account for fixture in doc.get("testSquadFixtures", {}).values()
                if fixture["state"] == "active" for account in fixture["accounts"].values()}

    def _scope_accounts(self, db, doc):
        accounts = self._accounts(db)
        for principal, account in self._fixture_accounts(doc).items():
            if principal in accounts:
                raise AdmissionRejected("TEST Squad principal already has permanent history")
            accounts[principal] = HistorySnapshot(principal, encoded(account["genesis"]), ())
        if len(accounts) > 64:
            raise AdmissionRejected("identity capacity")
        return accounts

    def _observe_permanent_floors(self, db, doc, heads):
        transient = self._fixture_accounts(doc)
        for principal, head in heads.items():
            if principal not in transient:
                self.store._observe_floor(db, principal, head)
            elif head != 0:
                raise AdmissionRejected("TEST Squad fixture cannot rotate")

    def _save_scope(self, db, scope, held, doc):
        document = encoded(doc)
        if len(document) > MAX_BYTES:
            raise AdmissionRejected("statement source capacity")
        row = (held[0] + 1, held[1], document)
        db.execute("UPDATE statement_scopes SET revision=?,nonce=?,document=? WHERE scope=?", (*row, scope))
        self._checkpoint(db, scope, row, write=True)

    def _verify(self, accounts, doc, at, candidates, statement_only, update=None):
        return self._verify_statement_graph(accounts, doc, at, candidates, statement_only, update)

    def _verify_statement_graph(
        self, accounts, doc, at, candidates, statement_only, update=None, *, owner_resolution=None, reader=None, browser_resolution=None
    ):
        principal = next(iter(accounts))
        account = accounts[principal]
        verifier = HistoryAdmission(self.store, grant_for=lambda _: None,
                                    trust_at=lambda _: doc["policy"], clock=self.clock)
        return json.loads(verifier._run_verifier(principal, at, timedForum=self.store is None, genesis=_record(account.genesis),
            entries=[_record(row) for row in account.entries], peers=_peer_inputs(principal, accounts),
            graph={"forum": doc["forum"], "rows": doc["rows"], "candidates": candidates,
                   "rotationMode": doc.get("rotationMode", "witnessed"),
                   "statementOnly": statement_only, **({"forumUpdate": update} if update is not None else {}),
                   **({"browserReader": reader} if reader is not None else {}),
                   **({"browserResolution": browser_resolution} if browser_resolution is not None else {}),
                   **({"ownerResolution": owner_resolution} if owner_resolution is not None else {})}))

    @staticmethod
    def _digest(revision, nonce, document):
        return hashlib.sha256(encoded(revision) + nonce + document).digest()

    def _checkpoint(self, db, scope, row, *, write=False):
        if not self.store.require_authority_checkpoint:
            return
        digest = hashlib.sha256(encoded([self.tenant, scope]) + self._digest(*row)).digest()
        if write:
            db.execute("INSERT INTO freshness.statement_checkpoints VALUES(?,?) "
                       "ON CONFLICT(scope) DO UPDATE SET digest=excluded.digest", (scope, digest))
        elif db.execute("SELECT digest FROM freshness.statement_checkpoints WHERE scope=?", (scope,)).fetchone() != (digest,):
            raise AdmissionRejected("statement checkpoint mismatch")

    def _load(self, db, scope, at):
        row = db.execute("SELECT revision,nonce,document FROM statement_scopes WHERE scope=?", (scope,)).fetchone()
        if row is None:
            raise AdmissionRejected("statement source not provisioned")
        self._checkpoint(db, scope, row)
        doc = json.loads(row[2])
        if type(doc["policyUntil"]) is not int or at >= doc["policyUntil"]:
            raise AdmissionRejected("statement policy expired")
        return row, doc

    def check_scope(self, scope, *, forum=None, rotation_mode=None):
        """Check an existing scope and its independent checkpoint without writes."""
        arguments = {"read_snapshot": True} if getattr(self.store, "provisioned_statements", False) else {}
        with self.store._transaction(write=False, **arguments) as db:
            _, doc = self._load(db, scope, int(self.clock()))
            if forum is not None and doc["forum"] != forum:
                raise AdmissionRejected("forum differs")
            if rotation_mode is not None and doc.get("rotationMode", "witnessed") != rotation_mode:
                raise AdmissionRejected("statement rotation mode differs")

    def _fence(self, db, scope, row, at, *, verified_authority=None):
        digest = authority_digest(db) if verified_authority is None else verified_authority
        message = encoded([self.tenant, scope, at, row[0], hashlib.sha256(row[2]).hexdigest(),
                           digest.hex()])
        return hmac.new(row[1], message, hashlib.sha256).hexdigest()

    def provision(self, scope, forum, policy, policy_until, *, exclusive_grant, rotation_mode="witnessed"):
        """Operator-only creation, empty rows, no imported snapshot or history.

        exclusive_grant(scope, forum) must independently attest that this new
        graph is exclusively admitted here. It is rechecked at commit.
        """
        if not isinstance(scope, str) or not scope or len(scope) > 128:
            raise AdmissionRejected("invalid scope")
        at = int(self.clock())
        def guard():
            self._guard(at, lambda: None)
            if not exclusive_grant(scope, forum):
                raise AdmissionRejected("no exclusive graph grant")
        guard()
        doc = {"forum": forum, "rows": [], "policy": json.loads(encoded(policy)), "policyUntil": policy_until}
        if rotation_mode == "owner-chain" and getattr(self.store, "provisioned_statements", False):
            doc["rotationMode"] = rotation_mode
        elif rotation_mode != "witnessed":
            raise AdmissionRejected("owner-chain mode requires a PostgreSQL statement source")
        if type(policy_until) is not int or policy_until <= at or len(encoded(doc)) > MAX_BYTES:
            raise AdmissionRejected("invalid policy")
        with self.store._transaction(write=True, before_commit=guard) as db:
            self.verifier(self._accounts(db), doc, at, [], False)
            row = (0, secrets.token_bytes(32), encoded(doc))
            if db.execute("SELECT 1 FROM statement_scopes WHERE scope=?", (scope,)).fetchone():
                raise HistoryConflict("scope already provisioned")
            db.execute("INSERT INTO statement_scopes VALUES(?,?,?,?)", (scope, *row))
            if self.store.require_authority_checkpoint:
                if not getattr(self.store, "provisioned_statements", False):
                    db.execute("CREATE TABLE IF NOT EXISTS freshness.statement_checkpoints (scope TEXT PRIMARY KEY, digest BLOB NOT NULL)")
                if db.execute("SELECT 1 FROM freshness.statement_checkpoints WHERE scope=?", (scope,)).fetchone():
                    raise AdmissionRejected("scope checkpoint already exists")
                self._checkpoint(db, scope, row, write=True)

    def read(self, scope, at, cancel=lambda: None, *, owner_chain=False):
        self._guard(at, cancel)
        transaction = {"write": False, "read_snapshot": True} if owner_chain else {"write": True}
        with self.store._transaction(**transaction, before_commit=lambda: self._guard(at, cancel)) as db:
            row, doc = self._load(db, scope, at)
            if owner_chain and doc.get("rotationMode") != "owner-chain":
                raise AdmissionRejected("statement rotation mode differs")
            result = self.verifier(self._scope_accounts(db, doc), doc, at, [], False)
            self._guard(at, cancel)
            if owner_chain:
                # Owner-chain floors are advanced through their separate CAS.
                if result["heads"]:
                    raise AdmissionRejected("unexpected witnessed head")
                fence = self._fence(db, scope, row, at, verified_authority=db.authority_revision)
            else:
                self._observe_permanent_floors(db, doc, result["heads"])
                fence = self._fence(db, scope, row, at)
            return {"snapshot": result["snapshot"], "fence": fence}

    def resolve_owner_chain(self, scope, at, key, floors, cancel):
        """Resolve the current signer and commit its verified monotonic floor."""
        from acl_service.infrastructure.forum_owner_chain_floor import OwnerChainFloor

        def guard():
            self._guard(at, cancel)

        guard()
        if not self.production_ready or floors.store is not self.store:
            raise AdmissionRejected("protected owner-chain source required")
        with self.store._transaction(write=False, before_commit=guard) as db:
            guard()
            row, doc = self._load(db, scope, at)
            if doc.get("rotationMode") != "owner-chain":
                raise AdmissionRejected("statement rotation mode differs")
            accounts = self._scope_accounts(db, doc)
            held, limit = floors._read(db, scope, list(accounts))
            result = self._verify_statement_graph(accounts, doc, at, [], False, owner_resolution={
                "key": key, "floors": {principal: floor.to_json() for principal, floor in held.items()},
            })
            guard()
            if result == {"conflict": True}:
                raise HistoryConflict("owner-chain floor or history changed")
            if result == {"principal": None}:
                return {"evaluatedAt": at, "principal": None}
            principal = result["principal"]
            if principal not in accounts or set(result) != {"principal", "next"}:
                raise AdmissionRejected("invalid owner-chain verifier response")
            before = held.get(principal)
            next_floor = OwnerChainFloor.parse(result["next"]) if result["next"] is not None else None
            floors._advance(db, scope, [(principal, before, next_floor)], held, limit)
            readback, _ = floors._read(db, scope, [principal])
            after = readback.get(principal)
            if after != next_floor:
                raise HistoryConflict("owner-chain floor readback changed")
            return {"evaluatedAt": at, "principal": principal,
                    "fence": self._fence(db, scope, row, at, verified_authority=db.authority_revision),
                    "before": before.to_json() if before is not None else None,
                    "floor": after.to_json() if after is not None else None}

    def initialize_owner_chain(self, scope, forum, policy, policy_until, rows, *, exclusive_grant, create):
        """Seed the initial owner-chain records under the operator's source lock."""
        if (not self.store.require_authority_checkpoint or not getattr(self.store, "provisioned_statements", False)
                or not isinstance(scope, str) or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", scope) is None
                or not isinstance(rows, list) or len(rows) != 2 or len(encoded(rows)) > 65536):
            raise AdmissionRejected("invalid owner-chain initialization")
        rotation, ownership = rows = json.loads(encoded(rows))
        if (not all(isinstance(row, dict) and set(row) == {"kind", "record", "soul"}
                    and isinstance(row["record"], dict) for row in rows)
                or rotation["kind"] != "owner-rotate" or rotation["record"].get("seq") != 1
                or ownership["kind"] != "object" or ownership["soul"] != forum
                or ownership["record"].get("owner") != rotation["record"].get("principal")):
            raise AdmissionRejected("initial owner rotation and forum required")
        at = int(self.clock())
        deadline = time.monotonic() + 10
        deadline_at = policy_until
        if type(deadline_at) is not int:
            raise AdmissionRejected("invalid policy")

        def guard():
            if not exclusive_grant(scope, forum):
                raise AdmissionRejected("no exclusive graph grant")
            if not at <= int(self.clock()) < deadline_at or time.monotonic() >= deadline:
                raise HistoryConflict("owner-chain initialization expired")

        guard()
        with self.store._transaction(write=True, before_commit=guard) as db:
            present = db.execute("SELECT 1 FROM statement_scopes WHERE scope=?", (scope,)).fetchone()
            if present:
                held, doc = self._load(db, scope, at)
                deadline_at = doc["policyUntil"]
                if doc["forum"] != forum or doc.get("rotationMode") != "owner-chain":
                    raise AdmissionRejected("owner-chain source differs")
                if doc["rows"]:
                    if any(row not in doc["rows"] for row in rows):
                        raise AdmissionRejected("initial owner-chain records differ")
                    return
            else:
                doc = {"forum": forum, "rows": [], "policy": json.loads(encoded(policy)),
                       "policyUntil": policy_until, "rotationMode": "owner-chain"}
            if not create:
                raise AdmissionRejected("initial owner-chain records required")
            accounts = self._accounts(db)
            account = accounts.get(rotation["record"].get("principal"))
            if len(accounts) != 1 or account is None or account.entries:
                raise AdmissionRejected("initial owner history required")
            # The only inputs are the enrolled genesis and two signed initial
            # records. This path evaluates no grants or other timed permissions.
            result = self.verifier(accounts, doc, at, rows, False)
            if result.get("retainedRows") != rows:
                raise AdmissionRejected("initial owner-chain verification differs")
            doc["rows"] = rows
            if present:
                self._save_scope(db, scope, held, doc)
            else:
                row = (0, secrets.token_bytes(32), encoded(doc))
                if len(row[2]) > MAX_BYTES:
                    raise AdmissionRejected("statement source capacity")
                db.execute("INSERT INTO statement_scopes VALUES(?,?,?,?)", (scope, *row))
                if db.execute("SELECT 1 FROM freshness.statement_checkpoints WHERE scope=?", (scope,)).fetchone():
                    raise AdmissionRejected("scope checkpoint already exists")
                self._checkpoint(db, scope, row, write=True)

    def enroll_test_signup(self, scope, body, witness, cancel, *, run_owner=None, run_expires=None):
        """Admit a new locally generated SEA key for the TEST wallet broker."""
        required = {"wallet", "principal", "genesis", "nonce", "expiresAt", "signature"}
        if not isinstance(body, dict) or set(body) not in (required, required | {"fixture"}):
            raise AdmissionRejected("invalid signup")
        fixture = squad_fixture_binding(body["fixture"], signup=True) if "fixture" in body else None
        for field, pattern in (
            ("wallet", r"0x[0-9a-f]{40}"),
            ("principal", r"[A-Za-z0-9_-]{64}\.[A-Za-z0-9_-]{64}"),
            ("nonce", r"[0-9a-f]{64}"),
            ("signature", r"[A-Za-z0-9_-]{128}"),
        ):
            if not isinstance(body[field], str) or re.fullmatch(pattern, body[field]) is None:
                raise AdmissionRejected("invalid signup field")
        genesis = body["genesis"]
        if not isinstance(genesis, dict) or type(genesis.get("issuedAt")) is not int:
            raise AdmissionRejected("invalid signup genesis")
        at = int(self.clock())
        expires = body["expiresAt"]
        if type(expires) is not int or not at < expires <= at + 60:
            raise AdmissionRejected("expired signup")
        principal = body["principal"]
        wallet = body["wallet"]
        authority = f"s3rch-test-signup-v1:https://test.s3r.ch:{self.tenant}:{scope}:{wallet}"
        if fixture:
            if not at < fixture["until"] <= at + SQUAD_FIXTURE_SECONDS:
                raise AdmissionRejected("TEST Squad fixture signup expired")
            authority += f":squad:{fixture['id']}:{fixture['role']}:{fixture['until']}"
        grant = {"principal": principal, "authority": authority, "nonce": body["nonce"], "expires_at": expires}
        canonical_genesis = encoded(genesis)

        def guard():
            if int(self.clock()) >= expires or (fixture and int(self.clock()) >= fixture["until"]):
                raise HistoryConflict("signup expired")
            cancel()

        with self.store._transaction(write=True, before_commit=guard) as db:
            guard()
            held, doc = self._load(db, scope, int(self.clock()))
            expires = min(expires, doc["policyUntil"])
            if doc.get("rotationMode") != "owner-chain":
                raise AdmissionRejected("owner-chain signup scope required")
            verifier = HistoryAdmission(self.store, grant_for=lambda _: None,
                                        trust_at=lambda _: doc["policy"], clock=self.clock)
            if verifier._verify(principal, at, genesis=genesis, entries=[], grant=grant,
                                signature=body["signature"], testSignup=True) != b"accepted":
                raise AdmissionRejected("invalid signup proof")
            # The scope document and account history each have an independent
            # checkpoint. Store only a tenant-local wallet digest in the graph.
            wallet_id = hashlib.sha256(encoded([self.tenant, wallet])).hexdigest()
            signups = doc.setdefault("testSignups", {})
            fixture_accounts = self._fixture_accounts(doc)
            if fixture:
                if run_owner is not None:
                    raise AdmissionRejected("TEST signup authorities cannot be combined")
                return self._enroll_squad_fixture(db, scope, held, doc, fixture, fixture_accounts, wallet_id,
                                                  principal, genesis, canonical_genesis, witness, at)
            run_members = None
            if run_owner is not None:
                candidate = doc.get("testSignupRun")
                if candidate is not None and candidate["owner"] != run_owner:
                    if run_expires is None:
                        raise AdmissionRejected("successor journal proof required")
                    self._retire_test_signup_run(db, doc, candidate, int(self.clock()))
                    candidate = None
                if candidate is None:
                    candidate = {"owner": run_owner, "principals": []}
                if run_expires is not None:
                    candidate["expiresAt"] = max(run_expires, candidate.get("expiresAt", 0))
                run_members = candidate["principals"]
                doc["testSignupRun"] = candidate
            stored = db.execute("SELECT genesis FROM history_accounts WHERE principal=?", (principal,)).fetchone()
            if signups.get(wallet_id) == principal and stored is not None:
                known = _record(stored[0])
                known.pop("attest", None)
                if encoded(known) == canonical_genesis:
                    if run_members is not None and principal not in run_members:
                        raise AdmissionRejected("signup belongs to a different run")
                    return False
            if (wallet_id in signups or stored is not None or principal in fixture_accounts
                    or any(account["wallet"] == wallet_id for account in fixture_accounts.values())):
                raise HistoryConflict("signup already bound")
            if not at - 300 <= genesis["issuedAt"] <= at:
                raise AdmissionRejected("fresh genesis required")
            attestation = witness(doc["policy"], principal, genesis["epub"], genesis["issuedAt"])
            self.store._insert_genesis(db, principal, encoded({**genesis, "attest": attestation}))
            # Verify the candidate graph before committing to preserve snapshot
            # size/capacity, complete history and the established owner.
            accounts = self._scope_accounts(db, doc)
            self.verifier(accounts, doc, at, [], False)
            signups[wallet_id] = principal
            if run_members is not None:
                if len(run_members) >= 4:
                    raise AdmissionRejected("device run enrollment capacity")
                run_members.append(principal)
            self._save_scope(db, scope, held, doc)
        return True

    def _enroll_squad_fixture(self, db, scope, held, doc, fixture, active, wallet_id, principal,
                              genesis, canonical_genesis, witness, at):
        fixtures = doc.get("testSquadFixtures", {})
        key, until, role = (fixture[field] for field in ("id", "until", "role"))
        run = fixtures.get(key)
        if run is None or run["state"] != "active" or run["until"] != until:
            raise HistoryConflict("TEST Squad fixture is closed")
        existing = run["accounts"].get(role)
        if existing:
            known = dict(existing["genesis"])
            known.pop("attest")
            if existing["principal"] == principal and existing["wallet"] == wallet_id and encoded(known) == canonical_genesis:
                return False
            raise HistoryConflict("TEST Squad role already bound")
        if (wallet_id in doc["testSignups"] or principal in active
                or any(account["wallet"] == wallet_id for account in active.values())
                or db.execute("SELECT 1 FROM history_accounts WHERE principal=?", (principal,)).fetchone()):
            raise HistoryConflict("signup already bound")
        if not at - 300 <= genesis["issuedAt"] <= at:
            raise AdmissionRejected("fresh genesis required")
        attestation = witness(doc["policy"], principal, genesis["epub"], genesis["issuedAt"])
        run["accounts"][role] = {"principal": principal, "wallet": wallet_id, "genesis": {**genesis, "attest": attestation}}
        self.verifier(self._scope_accounts(db, doc), doc, at, [], False)
        self._save_scope(db, scope, held, doc)
        return True

    def control_squad_fixture(self, scope, body, cancel):
        if not isinstance(body, dict) or body.get("action") not in ("pending", "reserve"):
            raise AdmissionRejected("invalid TEST Squad journal request")
        action = body["action"]
        keys = {"action"} if action == "pending" else {"action", "id", "until", "run"}
        if set(body) != keys:
            raise AdmissionRejected("invalid TEST Squad journal request")
        at = int(self.clock())
        with self.store._transaction(write=action == "reserve", before_commit=cancel) as db:
            held, doc = self._load(db, scope, at)
            if doc.get("rotationMode") != "owner-chain":
                raise AdmissionRejected("owner-chain signup scope required")
            fixtures = doc.setdefault("testSquadFixtures", {})
            pending = next(((key, item) for key, item in fixtures.items() if item["state"] != "closed"), None)
            if action == "pending":
                return {"pending": None if pending is None else {
                    "id": pending[0], "until": pending[1]["until"], "run": pending[1]["run"],
                }}
            key, until, run = (body[field] for field in ("id", "until", "run"))
            squad_fixture_binding({"id": key, "until": until, "role": "owner"}, signup=True)
            if not at < until <= at + SQUAD_FIXTURE_SECONDS or not isinstance(run, str) or re.fullmatch(r"[1-9][0-9]{0,19}", run) is None:
                raise AdmissionRejected("invalid TEST Squad reservation")
            if pending is not None:
                raise HistoryConflict("a TEST Squad fixture is still pending")
            fixtures = {name: item for name, item in fixtures.items() if item["until"] > at}
            if key in fixtures or len(fixtures) >= MAX_SQUAD_FIXTURES:
                raise HistoryConflict("TEST Squad fixture capacity")
            fixtures[key] = {"state": "active", "until": until, "run": run, "accounts": {}}
            doc["testSquadFixtures"] = fixtures
            self._save_scope(db, scope, held, doc)
            return {"reserved": True}

    def retire_squad_fixture(self, scope, body, cancel):
        fixture = squad_fixture_binding(body, signup=False)
        key, until, action = (fixture[field] for field in ("id", "until", "action"))
        at = int(self.clock())
        with self.store._transaction(write=True, before_commit=cancel) as db:
            held, doc = self._load(db, scope, at)
            if doc.get("rotationMode") != "owner-chain":
                raise AdmissionRejected("owner-chain signup scope required")
            run = doc.get("testSquadFixtures", {}).get(key)
            if run is None or run["state"] == "closed":
                return {"state": "closed"}
            if run["until"] != until:
                raise HistoryConflict("TEST Squad fixture differs")
            if run["state"] == "active":
                if action != "retire":
                    raise HistoryConflict("TEST Squad fixture still active")
                principals = {account["principal"] for account in run["accounts"].values()}
                owner = run["accounts"].get("owner", {}).get("principal")
                forums = sorted({row["record"]["object"] for row in doc["rows"] if row["kind"] == "object"
                                 and row["record"]["owner"] == owner and row["record"]["object"].startswith("forum_")})
                if len(forums) > 2 or doc["forum"] in forums:
                    raise AdmissionRejected("TEST Squad forum scope differs")
                if any(update["principal"] in principals for update in doc.get("forumUpdates", {}).values()):
                    raise AdmissionRejected("TEST Squad has hosted updates")
                doc["rows"] = [row for row in doc["rows"] if row["record"].get("owner") not in principals
                               and not (row["kind"] in ("see", "post") and row["record"].get("accessor") in principals)]
                if "delegationRows" in doc:
                    verifier = HistoryAdmission(self.store, grant_for=lambda _: None,
                                                trust_at=lambda _: doc["policy"], clock=self.clock)
                    doc["delegationRows"] = json.loads(verifier._run_verifier(owner, at, retireDelegations={
                        "rows": doc["delegationRows"], "principals": sorted(principals),
                    }))
                github_run = run["run"]
                run.clear()
                run.update(state="retiring", until=until, run=github_run, owner=owner, forums=forums,
                           settledAt=at + SQUAD_WRITE_DRAIN_SECONDS)
                self.verifier(self._scope_accounts(db, doc), doc, at, [], False)
                self._save_scope(db, scope, held, doc)
            if at < run["settledAt"]:
                return {"state": "settling"}
            if action == "retire":
                return {"state": "retiring", "owner": run["owner"], "forums": run["forums"]}
            run.clear()
            run.update(state="closed", until=until)
            self._save_scope(db, scope, held, doc)
            return {"state": "closed"}

    def _retire_test_signup_run(self, db, doc, candidate, at):
        # Only the exclusive successor journal may reach this path. Records
        # created before the expiry contract lack sufficient cleanup authority.
        expires = candidate.get("expiresAt")
        if type(expires) is not int or at < expires:
            raise HistoryConflict("predecessor signup run has not expired")
        principals = candidate["principals"]
        if has_owner_rotation(doc, principals):
            raise AdmissionRejected("run actor has an owner-chain rotation")
        signups = doc["testSignups"]
        for principal in principals:
            wallets = [wallet for wallet, owner in signups.items() if owner == principal]
            if (len(wallets) != 1 or db.execute(
                    "SELECT 1 FROM history_entries WHERE principal = ?", (principal,)).fetchone()
                    or db.execute("SELECT 1 FROM history_ciphertext WHERE principal = ?", (principal,)).fetchone()
                    or db.execute("SELECT 1 FROM history_head_floors WHERE principal = ? AND head != 0", (principal,)).fetchone()):
                raise AdmissionRejected("run actor no longer has an isolated signup history")
            heads = db.execute("SELECT kind,generation,digest FROM freshness.ciphertext_heads WHERE principal = ?",
                               (principal,)).fetchall()
            empty = hashlib.sha256(b"").digest()
            if set(heads) != {("recovery", 0, empty), ("wraps", 0, empty)}:
                raise AdmissionRejected("run actor has changed ciphertext checkpoint")
            db.execute("DELETE FROM freshness.ciphertext_heads WHERE principal = ? AND generation = 0", (principal,))
            db.execute("DELETE FROM history_head_floors WHERE principal = ? AND head = 0", (principal,))
            if db.execute("DELETE FROM history_accounts WHERE principal = ?", (principal,)).rowcount != 1:
                raise HistoryConflict("run actor disappeared")
            del signups[wallets[0]]

    def test_wallet_transfer_policy(self, scope, at, request_scope):
        """Read the witness keys for this canonical statement scope without taking a writer lock."""
        with self.store._transaction(write=False, read_snapshot=True) as db:
            _, doc = self._load(db, scope, at)
            if doc.get("rotationMode") != "owner-chain":
                raise AdmissionRejected("wallet transfer needs an owner-chain scope")
            return {"until": doc["policyUntil"], "trust": doc["policy"],
                    "scopes": [request_scope], "activePrincipals": [], "testSignupScope": scope}

    @contextmanager
    def test_signup_authority(self, scope, run_owner, cancel):
        """Hold the canonical checkpoint through the caller's Contacts transaction."""
        at = int(self.clock())
        self._guard(at, cancel)
        with self.store._transaction(write=False) as db:
            _, doc = self._load(db, scope, at)
            candidate = doc.get("testSignupRun")
            if doc.get("rotationMode") != "owner-chain" or candidate is None or candidate["owner"] != run_owner:
                yield {}, None
                return
            accounts = self._accounts(db)
            selected = {principal: accounts.get(principal) for principal in candidate["principals"]}
            if has_owner_rotation(doc, selected) or any(account is None or account.entries for account in selected.values()):
                raise AdmissionRejected("fresh actor history changed")
            self._guard(at, cancel)
            yield selected, doc.get("policy")

    def test_signup_actor(self, scope, principal, run_owner, cancel):
        with self.test_signup_authority(scope, run_owner, cancel) as (actors, _):
            return principal in actors

    def append(self, scope, at, fence, rows, cancel=lambda: None, *, statement_only=True):
        return self._append(scope, at, fence, rows, cancel, statement_only=statement_only)

    def append_forum_update(self, scope, at, fence, rows, update, *, hold_delivery=None,
                            authorize_commit=None, cancel=lambda: None):
        """Trusted coordinator only. Hold Plane's serialization through commit.

        A local coordinator may hold a delivery guard over the transaction.
        The service coordinator instead obtains an exact durable Plane decision
        while the source write lock excludes changes to the checked ACL.
        """
        bound = forum_update(update)
        if bound["tenant"] != self.tenant:
            raise AdmissionRejected("forum update tenant differs")
        self._guard(at, cancel)
        if (hold_delivery is None) == (authorize_commit is None):
            raise AdmissionRejected("exactly one Plane commit authority required")
        if authorize_commit is not None:
            return self._append(scope, at, fence, rows, cancel, statement_only=True,
                                update=bound, authorize_commit=authorize_commit)
        with hold_delivery(json.loads(encoded(bound))) as current:
            def guard():
                cancel()
                current()
            return self._append(scope, at, fence, rows, guard, statement_only=True, update=bound)

    def _append(self, scope, at, fence, rows, cancel, *, statement_only, update=None, authorize_commit=None):
        self._guard(at, cancel)
        minimum = 0 if update is not None else 1
        if not isinstance(fence, str) or not re.fullmatch(r"[0-9a-f]{64}", fence) or not isinstance(rows, list) or not minimum <= len(rows) <= 65 or len(encoded(rows)) > 65536:
            raise AdmissionRejected("invalid append")
        # Detach caller-owned input before verification or mutation.
        rows = json.loads(encoded(rows))

        def before_commit():
            self._guard(at, cancel)
            if authorize_commit is not None:
                authorize_commit(json.loads(encoded(update)))
                self._guard(at, cancel)

        with self.store._transaction(write=True, before_commit=before_commit) as db:
            held, doc = self._load(db, scope, at)
            if not hmac.compare_digest(fence, self._fence(db, scope, held, at)):
                raise HistoryConflict("statement source changed")
            updates = doc.get("forumUpdates", {})
            if update is not None:
                if update["forumId"] != doc["forum"]:
                    raise AdmissionRejected("forum differs")
                key = f'{update["deliveryId"]}:{update["sequence"]}'
                previous = updates.get(key)
                if previous is not None:
                    if previous != update or rows:
                        raise HistoryConflict("forum update already retained")
                else:
                    if len(updates) >= 256 or any(prior["statementId"] == update["statementId"] for prior in updates.values()):
                        raise AdmissionRejected("forum update ID unavailable")
                    if not any(isinstance(row, dict) and row.get("kind") == "object"
                               and isinstance(row.get("record"), dict)
                               and row["record"].get("object") == update["statementId"]
                               and row["record"].get("owner") == update["principal"] for row in rows):
                        raise AdmissionRejected("new signed statement object required")
                    updates[key] = update
                    doc["forumUpdates"] = updates
            extra = (update,) if update is not None else ()
            result = self.verifier(self._scope_accounts(db, doc), doc, at, rows, statement_only, *extra)
            snapshot = result["snapshot"]
            if len(snapshot["rows"]) > 1024 or len(encoded(snapshot)) > MAX_BYTES:
                raise AdmissionRejected("statement capacity")
            self._observe_permanent_floors(db, doc, result["heads"])
            retained = result.get("retainedRows", snapshot["rows"])
            if doc.get(self.row_field, []) == retained:
                if update is not None and previous is None:
                    raise AdmissionRejected("forum statement object already retained")
                return True
            doc[self.row_field] = retained
            document = encoded(doc)
            if len(document) > MAX_BYTES:
                raise AdmissionRejected("statement source capacity")
            next_row = (held[0] + 1, held[1], document)
            db.execute("UPDATE statement_scopes SET revision=?,nonce=?,document=? WHERE scope=?", (*next_row, scope))
            self._checkpoint(db, scope, next_row, write=True)
        return True

    def replace_policy(self, scope, expected_revision, policy, policy_until, *, authorize):
        """Operator-only policy update invalidates outstanding fences."""
        at = int(self.clock())
        def guard():
            self._guard(at, lambda: None)
            if not authorize(scope, policy, policy_until):
                raise AdmissionRejected("policy update not authorized")
        guard()
        policy = json.loads(encoded(policy))
        if type(policy_until) is not int or policy_until <= at:
            raise AdmissionRejected("expired policy")
        with self.store._transaction(write=True, before_commit=guard) as db:
            held = db.execute("SELECT revision,nonce,document FROM statement_scopes WHERE scope=?", (scope,)).fetchone()
            if held is None or held[0] != expected_revision:
                raise HistoryConflict("policy source changed")
            self._checkpoint(db, scope, held)
            doc = json.loads(held[2]); doc.update(policy=policy, policyUntil=policy_until)
            self.verifier(self._scope_accounts(db, doc), doc, at, [], False)
            row = (held[0] + 1, held[1], encoded(doc))
            if len(row[2]) > MAX_BYTES:
                raise AdmissionRejected("policy capacity")
            db.execute("UPDATE statement_scopes SET revision=?,nonce=?,document=? WHERE scope=?", (*row, scope))
            self._checkpoint(db, scope, row, write=True)
