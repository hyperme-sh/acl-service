"""Trusted adapter. The transport supplies only the record bytes and proof."""
import atexit
import json
import os
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict, HistoryStore


FORK_PREFIX = b"acl-rotation-fork-v1\x00"


class RotationFork(AdmissionRejected):
    """Conflicting authenticated rotations have frozen this account."""


class _HistoryEvaluationExpired(AdmissionRejected):
    """The observation no longer belongs to the current evaluation second."""


@dataclass(frozen=True)
class EnrollmentGrant:
    """Provisioned for a principal created under exclusive ACL authority from genesis."""
    principal: str
    authority: str
    nonce: str
    expires_at: int


def _record(raw):
    if not isinstance(raw, bytes) or len(raw) > 256 * 1024:
        raise AdmissionRejected("invalid record size")

    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise AdmissionRejected("duplicate record property")
        return obj

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise AdmissionRejected("invalid record")
    return value


def _peer_inputs(principal, accounts):
    peers = []
    for owner, account in accounts.items():
        if owner == principal:
            continue
        frozen = any(row.startswith(FORK_PREFIX) for row in account.entries)
        peers.append(dict(principal=owner, genesis=_record(account.genesis), frozen=frozen, entries=[
            _record(row) for row in account.entries if not row.startswith(FORK_PREFIX)
        ]))
    return peers


_VERIFIER = ("node", Path(__file__).with_name("verify.mjs"))


class _UnusedVerifiers:
    """Load the Node imports before the next request. Each child reads stdin once."""

    def __init__(self):
        self._lock = threading.Lock()
        self._idle = []

    def _take(self):
        with self._lock:
            while self._idle:
                child = self._idle.pop(0)
                if child.poll() is None:
                    return child
                child.stdin.close()
                child.stdout.close()
        return self._spawn()

    @staticmethod
    def _spawn():
        return subprocess.Popen(_VERIFIER, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                env={"PATH": os.environ["PATH"]})

    def _fill(self):
        # One credential and one graph evaluation per browser operation.
        with self._lock:
            while len(self._idle) < 2:
                try:
                    self._idle.append(self._spawn())
                except OSError:
                    # Warming is optional. A required spawn still propagates failure.
                    break

    def run(self, data):
        with self._take() as child:
            try:
                output, _ = child.communicate(data, timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                child.kill()
                child.wait()
                raise
            if child.returncode:
                raise AdmissionRejected("SociACL verification failed")
        self._fill()
        return output

    def close(self):
        with self._lock:
            while self._idle:
                with self._idle.pop() as child:
                    child.kill()


_browser_verifiers = _UnusedVerifiers()
atexit.register(_browser_verifiers.close)


class HistoryAdmission:
    def __init__(self, store: HistoryStore, *, grant_for, trust_at, clock=time.time):
        self.store = store
        self.grant_for = grant_for
        self.trust_at = trust_at
        self.clock = clock

    def _run_verifier(self, principal, now, **inputs):
        payload = dict(principal=principal, now=now, trust=self.trust_at(now), **inputs)
        data = json.dumps(payload, allow_nan=False).encode()
        if os.getenv("S3RCH_TEST_SQUAD_CREATION") == "true" and (
            inputs.get("credentialClaims") is True or "browserResolution" in inputs.get("graph", {})
            or "browserResolution" in inputs.get("agentGraph", {})
        ):
            return _browser_verifiers.run(data)
        result = subprocess.run(_VERIFIER, input=data, timeout=10, check=False, stdout=subprocess.PIPE)
        if result.returncode:
            raise AdmissionRejected("SociACL verification failed")

        return result.stdout

    def _verify(self, principal, now, **inputs):
        outcome = self._run_verifier(principal, now, **inputs)
        if outcome not in (b"accepted", b"fork"):
            raise AdmissionRejected("invalid verifier response")
        return outcome

    def observe_store_head(self, principal: str):
        """Observe committed authority for recovery and wrap; never authorize a later write."""
        try:
            head, _, _ = self._observed_snapshot(principal)
        except _HistoryEvaluationExpired:
            # Give fresh verification a full evaluation second and reread authority.
            now = self.clock()
            time.sleep(int(now) + 1 - now)
            head, _, _ = self._observed_snapshot(principal)
        return head

    def _require_evaluation(self, at):
        if int(self.clock()) != at:
            raise _HistoryEvaluationExpired("history evaluation expired")

    def _observed_snapshot(self, principal):
        at = int(self.clock())
        revision, accounts = self.store.read_authority()
        snapshot = accounts.get(principal)
        if snapshot is None:
            raise AdmissionRejected("no enrolled history")
        if any(row.startswith(FORK_PREFIX) for row in snapshot.entries):
            raise RotationFork("history frozen")
        result = json.loads(self._run_verifier(
            principal, at, observe=True, genesis=_record(snapshot.genesis),
            entries=[_record(row) for row in snapshot.entries], peers=_peer_inputs(principal, accounts),
        ))
        self._require_evaluation(at)
        self.store.observe_head(principal, result["sequence"], authority_revision=revision,
                                before_commit=lambda: self._require_evaluation(at))
        self._require_evaluation(at)
        return result, revision, at

    def read_store_row(self, principal: str, kind: str, target: str):
        """Read one ciphertext row and its generation against verified account history."""
        if kind == "recovery" and target not in ("current", "pending"):
            raise AdmissionRejected("invalid recovery slot")
        if kind not in ("recovery", "wraps") or not target or len(target) > 512:
            raise AdmissionRejected("invalid ciphertext target")
        head, revision, at = self._observed_snapshot(principal)
        generation, payload = self.store.read_ciphertext(principal, kind, authority_revision=revision,
                                                        before_commit=lambda: self._require_evaluation(at))
        rows = json.loads(payload) if payload else {}
        self._require_evaluation(at)
        return {"generation": generation, "head": {k: head[k] for k in ("sequence", "currentKey", "currentEpub")},
                "row": rows.get(target)}

    def apply_store_operation(self, principal: str, kind: str, operation: dict):
        """Apply a signed ciphertext mutation once. Conflicts require a fresh signed operation."""
        head, revision, at = self._observed_snapshot(principal)
        generation, payload = self.store.read_ciphertext(principal, kind, authority_revision=revision,
                                                        before_commit=lambda: self._require_evaluation(at))
        message = dict(principal=principal, kind=kind, head=head, generation=generation,
                       rows=json.loads(payload) if payload else {}, operation=operation)
        verified = subprocess.run(
            ["node", Path(__file__).with_name("store-operation.mjs")],
            input=json.dumps(message, allow_nan=False).encode(), timeout=10, stdout=subprocess.PIPE,
        )
        if verified.returncode or not verified.stdout:
            raise AdmissionRejected("invalid signed store operation")
        self._require_evaluation(at)
        self.store.write_verified_ciphertext(principal, kind, verified.stdout, generation=generation,
                                             head=head["sequence"], authority_revision=revision,
                                             before_commit=lambda: self._require_evaluation(at))
        return generation + 1

    def enroll(self, principal: str, genesis: bytes, signature: str, *, before_commit=None):
        if before_commit is not None and not callable(before_commit):
            raise ValueError("callable enrollment guard required")
        now = int(self.clock())
        grant = self.grant_for(principal)
        if (not grant or grant.principal != principal or not grant.authority or
                not grant.nonce or now >= grant.expires_at):
            raise AdmissionRejected("no active enrollment grant")
        self._verify(principal, now, genesis=_record(genesis), entries=[],
                     grant=asdict(grant), signature=signature)
        def current():
            if before_commit is not None:
                before_commit()
            if int(self.clock()) >= grant.expires_at or self.grant_for(principal) != grant:
                raise AdmissionRejected("enrollment grant changed or expired")

        current()
        self.store.enroll(principal, genesis, before_commit=current)

    def admit(self, principal: str, record: bytes, *, before_commit=None):
        if before_commit is not None and not callable(before_commit):
            raise ValueError("callable admission guard required")
        candidate = _record(record)
        guard_failed = False
        def guarded():
            nonlocal guard_failed
            try: before_commit()
            except BaseException:
                guard_failed = True
                raise
        commit_guard = guarded if before_commit is not None else None
        while True:
            if commit_guard is not None: commit_guard()
            try:
                return self._admit_once(principal, record, candidate, before_commit=commit_guard)
            except HistoryConflict:
                # A verified sibling may have won the race. Re-evaluate that
                # rotation from the new committed snapshot before deciding.
                if guard_failed or candidate.get("kind") != "rotate":
                    raise

    def _admit_once(self, principal, record, candidate, *, before_commit=None):
        snapshot = self.store.read(principal)
        if snapshot is None or snapshot.principal != principal:
            raise AdmissionRejected("no enrolled history")
        if any(row.startswith(FORK_PREFIX) for row in snapshot.entries):
            raise RotationFork("history frozen")
        rows = [_record(row) for row in snapshot.entries]
        def wallet_rotation(row):
            return (row.get("kind") == "rotate" and isinstance(row.get("authorizer"), dict)
                    and row["authorizer"].get("kind") == "wallet")

        fence = {}
        if before_commit is not None: fence["before_commit"] = before_commit
        peers = None
        if wallet_rotation(candidate) or any(map(wallet_rotation, rows)):
            revision, accounts = self.store.read_authority()
            if accounts.get(principal) != snapshot:
                raise HistoryConflict("target changed during wallet lookup")
            fence["authority_revision"] = revision
            peers = _peer_inputs(principal, accounts)
        outcome = self._verify(principal, int(self.clock()), genesis=_record(snapshot.genesis),
                               entries=rows, record=candidate, peers=peers)
        if outcome == b"fork":
            self.store.append(principal, snapshot.revision, FORK_PREFIX + record, **fence)
            raise RotationFork("history frozen")
        if candidate.get("kind") == "rotate":
            fence["verified_rotation"] = candidate["seq"]
        self.store.append(principal, snapshot.revision, record, **fence)
