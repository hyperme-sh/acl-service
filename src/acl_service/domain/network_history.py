"""Admit public network records and replay the committed journal with SociACL."""
import json
from pathlib import Path
import subprocess
import time

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict


class NetworkNotEnrolled(LookupError):
    """No signed genesis has been stored for this principal."""


class NetworkHistoryUnavailable(RuntimeError):
    """The authoritative history or verifier is unavailable."""


def verify(genesis, entries, context):
    payload = json.dumps(dict(genesis=genesis, entries=entries, context=context), allow_nan=False)
    try:
        result = subprocess.run(
            [Path("/opt/acl-admission/acl-network-history")],
            input=payload, text=True, stdout=subprocess.PIPE, timeout=5, check=True,
        )
        outcome = json.loads(result.stdout)
        if outcome["ok"] is False:
            raise AdmissionRejected("Invalid network history")
        if outcome["ok"] is True and isinstance(outcome["value"], dict):
            return outcome["value"]
    except AdmissionRejected:
        raise
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as exc:
        raise NetworkHistoryUnavailable("SociACL verifier unavailable") from exc
    raise NetworkHistoryUnavailable("Invalid SociACL verifier response")


def same_record(first, second):
    # JSON booleans, numbers and strings have distinct wire types.
    return json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


class NetworkHistory:
    def __init__(self, store, founders, *, verifier=verify, clock=time.time):
        self.store = store
        self.founders = founders
        self.verify = verifier
        self.clock = clock

    def _view(self, genesis, entries, principal, floor, at):
        founder = self.founders[principal]
        context = dict(principal=principal, founderKey=founder, now=at, **floor)
        state = self.verify(genesis, entries, context)
        return {**state, "founderKey": founder, "genesis": genesis, "entries": entries}

    def enroll(self, principal, record):
        with self.store.transaction(principal, write=True) as tx:
            held = tx.read()
            if held is not None:
                if not same_record(held[0], record):
                    raise HistoryConflict("Network already enrolled")
                return self._view(*held[:2], principal, held[2], int(self.clock()))
            view = self._view(record, [], principal, {}, int(self.clock()))
            tx.enroll(record, view["headId"])
            return view

    def current(self, principal):
        with self.store.transaction(principal, write=False) as tx:
            genesis, entries, floor = self._required(tx)
            return self._view(genesis, entries, principal, floor, int(self.clock()))

    @staticmethod
    def _required(tx):
        value = tx.read()
        if value is None:
            raise NetworkNotEnrolled()
        return value

    def append(self, principal, record, authorize_cancel):
        with self.store.transaction(principal, write=True) as tx:
            genesis, entries, floor = self._required(tx)
            seq = record.get("seq")
            if type(seq) is not int or seq < 1:
                raise AdmissionRejected("Invalid sequence")
            if seq <= len(entries) and same_record(entries[seq - 1]["record"], record):
                return self._view(genesis, entries, principal, floor, int(self.clock()))
            if seq != len(entries) + 1:
                raise HistoryConflict("Refresh the current head")
            at = int(self.clock())
            current = self._view(genesis, entries, principal, floor, at)
            candidate = {"record": record, "recordedAt": at}
            is_cancel = record.get("kind") == "network-cancel"
            if is_cancel:
                # Provisional until User authorizes the signed subject below.
                candidate["adminSigner"] = record.get("signer")
            updated = self._view(genesis, [*entries, candidate], principal, floor, at)
            if is_cancel:
                authorize_cancel(principal, record["subject"])
            # The head remains locked. Between verification and publication the
            # only time-driven change to existing authority is a pending deadline.
            recorded_at = int(self.clock())
            recovery = current["recovery"]
            if recorded_at < at or (recovery and recovery["status"] == "pending"
                                    and at < recovery["endsAt"] <= recorded_at):
                raise HistoryConflict("Network authority changed during admission")
            candidate["recordedAt"] = recorded_at
            tx.append(candidate, updated["headSeq"], updated["headId"])
        # Replaying at the published time also reports the actual deadline if
        # verification or User lookup crossed a second before commit.
        return self.current(principal)
