"""Admit public network records and replay the committed journal with SociACL."""
from dataclasses import dataclass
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


@dataclass
class NetworkJournal:
    principal: str
    founder: str
    genesis: dict
    entries: list
    floor: dict


class NetworkHistory:
    def __init__(self, store, founders, *, verifier=verify, clock=time.time):
        self.store = store
        self.founders = founders
        self.verify = verifier
        self.clock = clock

    def _view(self, journal, at, candidate=None):
        context = dict(principal=journal.principal, founderKey=journal.founder, now=at, **journal.floor)
        entries = journal.entries if candidate is None else [*journal.entries, candidate]
        state = self.verify(journal.genesis, entries, context)
        return {**state, "founderKey": journal.founder, "genesis": journal.genesis, "entries": entries}

    def enroll(self, principal, record):
        founder = self.founders.get(principal)
        with self.store.transaction(principal, write=True) as tx:
            held = tx.read()
            if founder is None:
                if held is None:
                    raise NetworkNotEnrolled()
                founder = held.founder
            if held is not None:
                if held.founder != founder:
                    raise HistoryConflict("Network already enrolled with another founder")
                at = int(self.clock())
                current = self._view(held, at)
                if not same_record(held.genesis, record):
                    original = NetworkJournal(principal, founder, held.genesis, [], {})
                    proposal = NetworkJournal(principal, founder, record, [], {})
                    if self._view(original, at)["headId"] != self._view(proposal, at)["headId"]:
                        raise HistoryConflict("Network already enrolled with another genesis")
                return current
            journal = NetworkJournal(principal, founder, record, [], {})
            view = self._view(journal, int(self.clock()))
            tx.enroll(record, founder, view["headId"])
            return view

    def founder(self, principal):
        with self.store.transaction(principal, write=False) as tx:
            retained = tx.founder()
        key = retained if retained is not None else self.founders.get(principal)
        if key is None:
            raise NetworkNotEnrolled()
        return {"principal": principal, "founderKey": key}

    def current(self, principal):
        with self.store.transaction(principal, write=False) as tx:
            journal = self._required(tx)
            at = int(self.clock())
        return self._view(journal, at)

    @staticmethod
    def _required(tx):
        value = tx.read()
        if value is None:
            raise NetworkNotEnrolled()
        return value

    def append(self, principal, record, authorize_cancel):
        with self.store.transaction(principal, write=True) as tx:
            journal = self._required(tx)
            entries = journal.entries
            seq = record.get("seq")
            if type(seq) is not int or seq < 1:
                raise AdmissionRejected("Invalid sequence")
            if seq <= len(entries) and same_record(entries[seq - 1]["record"], record):
                return self._view(journal, int(self.clock()))
            if seq != len(entries) + 1:
                raise HistoryConflict("Refresh the current head")
            at = int(self.clock())
            current = self._view(journal, at)
            candidate = {"record": record, "recordedAt": at}
            is_cancel = record.get("kind") == "network-cancel"
            if is_cancel:
                # Provisional until User authorizes the signed subject below.
                candidate["adminSigner"] = record.get("signer")
            updated = self._view(journal, at, candidate)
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
