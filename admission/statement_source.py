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


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def has_owner_rotation(document, principals):
    return any(row['kind'] == 'owner-rotate' and row['record']['principal'] in principals
               for row in document.get('rows', ()) if isinstance(row, dict) and 'kind' in row)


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
    for field, maximum in (("forumId", 256), ("principal", 128), ("statementId", 256), ("signature", 32768)):
        if not isinstance(value[field], str) or not 0 < len(value[field]) <= maximum:
            raise AdmissionRejected("invalid signed forum update")
    if not value["signature"].startswith("SEA") or type(value["sequence"]) is not int or not 0 < value["sequence"] <= 2**53 - 1:
        raise AdmissionRejected("invalid forum update sequence or signature")
    if not isinstance(value["attestation"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{86}", value["attestation"]):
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
        accounts = {}
        for principal, genesis in db.execute("SELECT principal,genesis FROM history_accounts ORDER BY principal"):
            entries = tuple(row[0] for row in db.execute(
                "SELECT entry FROM history_entries WHERE principal=? ORDER BY revision", (principal,)))
            if any(row.startswith(FORK_PREFIX) for row in entries):
                raise AdmissionRejected("frozen identity history")
            accounts[principal] = HistorySnapshot(principal, genesis, entries)
        if not accounts or len(accounts) > 64:
            raise AdmissionRejected("identity capacity")
        return accounts

    def _verify(self, accounts, doc, at, candidates, statement_only, update=None):
        principal = next(iter(accounts))
        account = accounts[principal]
        verifier = HistoryAdmission(self.store, grant_for=lambda _: None,
                                    trust_at=lambda _: doc["policy"], clock=self.clock)
        return json.loads(verifier._run_verifier(principal, at, genesis=_record(account.genesis),
            entries=[_record(row) for row in account.entries], peers=_peer_inputs(principal, accounts),
            graph={"forum": doc["forum"], "rows": doc["rows"], "candidates": candidates,
                   "rotationMode": doc.get("rotationMode", "witnessed"),
                   "statementOnly": statement_only, **({"forumUpdate": update} if update is not None else {})}))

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

    def _fence(self, db, scope, row, at):
        message = encoded([self.tenant, scope, at, row[0], hashlib.sha256(row[2]).hexdigest(),
                           authority_digest(db).hex()])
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

    def read(self, scope, at, cancel=lambda: None):
        self._guard(at, cancel)
        with self.store._transaction(write=True, before_commit=lambda: self._guard(at, cancel)) as db:
            row, doc = self._load(db, scope, at)
            result = self.verifier(self._accounts(db), doc, at, [], False)
            self._guard(at, cancel)
            for principal, head in result["heads"].items():
                self.store._observe_floor(db, principal, head)
            return {"snapshot": result["snapshot"], "fence": self._fence(db, scope, row, at)}

    def enroll_test_signup(self, scope, body, witness, cancel, *, run_owner=None, run_expires=None):
        """Admit a new locally generated SEA key for the TEST wallet broker."""
        if not isinstance(body, dict) or set(body) != {"wallet", "principal", "genesis", "nonce", "expiresAt", "signature"}:
            raise AdmissionRejected("invalid signup")
        for field, pattern in (
            ("wallet", r"0x[0-9a-f]{40}"),
            ("principal", r"[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}"),
            ("nonce", r"[0-9a-f]{64}"),
            ("signature", r"[A-Za-z0-9_-]{86}"),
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
        grant = {"principal": principal, "authority": authority, "nonce": body["nonce"], "expires_at": expires}
        canonical_genesis = encoded(genesis)

        def guard():
            if int(self.clock()) >= expires:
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
            if wallet_id in signups or stored is not None:
                raise HistoryConflict("signup already bound")
            if not at - 300 <= genesis["issuedAt"] <= at:
                raise AdmissionRejected("fresh genesis required")
            attestation = witness(doc["policy"], principal, genesis["epub"], genesis["issuedAt"])
            self.store._insert_genesis(db, principal, encoded({**genesis, "attest": attestation}))
            # Verify the candidate graph before committing to preserve snapshot
            # size/capacity, complete history and the established owner.
            accounts = self._accounts(db)
            self.verifier(accounts, doc, at, [], False)
            signups[wallet_id] = principal
            if run_members is not None:
                if len(run_members) >= 4:
                    raise AdmissionRejected("device run enrollment capacity")
                run_members.append(principal)
            document = encoded(doc)
            if len(document) > MAX_BYTES:
                raise AdmissionRejected("statement source capacity")
            row = (held[0] + 1, held[1], document)
            db.execute("UPDATE statement_scopes SET revision=?,nonce=?,document=? WHERE scope=?", (*row, scope))
            self._checkpoint(db, scope, row, write=True)
        return True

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
            result = self.verifier(self._accounts(db), doc, at, rows, statement_only, *extra)
            snapshot = result["snapshot"]
            if len(snapshot["rows"]) > 1024 or len(encoded(snapshot)) > MAX_BYTES:
                raise AdmissionRejected("statement capacity")
            for principal, head in result["heads"].items():
                self.store._observe_floor(db, principal, head)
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
            self.verifier(self._accounts(db), doc, at, [], False)
            row = (held[0] + 1, held[1], encoded(doc))
            if len(row[2]) > MAX_BYTES:
                raise AdmissionRejected("policy capacity")
            db.execute("UPDATE statement_scopes SET revision=?,nonce=?,document=? WHERE scope=?", (*row, scope))
            self._checkpoint(db, scope, row, write=True)
