from contextlib import contextmanager
from copy import deepcopy
from unittest.mock import Mock

import pytest

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.domain.network_history import NetworkHistory, NetworkNotEnrolled


NETWORK = "example.test"
GENESIS = {"v": 1, "kind": "network-genesis", "principal": NETWORK}


class Store:
    def __init__(self):
        self.snapshot = None

    @contextmanager
    def transaction(self, principal, *, write):
        before = deepcopy(self.snapshot)
        try:
            yield self
        except BaseException:
            self.snapshot = before
            raise

    def read(self):
        return self.snapshot

    def enroll(self, record, head):
        self.snapshot = (record, [], {"headSeq": 0, "headId": head})

    def append(self, entry, seq, head):
        genesis, entries, _ = self.snapshot
        self.snapshot = genesis, [*entries, entry], {"headSeq": seq, "headId": head}


def verifier(genesis, entries, context):
    if genesis != GENESIS or context["founderKey"] != "founder":
        raise AdmissionRejected()
    assert context["principal"] == NETWORK
    if "headSeq" in context:
        assert context["headId"] == str(context["headSeq"])
    for i, entry in enumerate(entries):
        if entry["record"].get("sig") != "valid" or entry["record"].get("seq") != i + 1:
            raise AdmissionRejected()
    return {"principal": NETWORK, "headSeq": len(entries), "headId": str(len(entries)),
            "rootKey": "current", "policy": {}, "recovery": None}


def service(clock=lambda: 10):
    return NetworkHistory(Store(), {NETWORK: "founder"}, verifier=verifier, clock=clock)


def test_enrollment_retry_and_restore():
    source = service()
    with pytest.raises(NetworkNotEnrolled):
        source.current(NETWORK)
    genesis_view = source.enroll(NETWORK, GENESIS)
    assert source.enroll(NETWORK, dict(reversed(tuple(GENESIS.items())))) == genesis_view
    with pytest.raises(HistoryConflict):
        source.enroll(NETWORK, dict(GENESIS, v=True))
    row = {"kind": "network-rotate", "seq": 1, "sig": "valid"}
    current = source.append(NETWORK, row, None)
    assert source.append(NETWORK, row, None) == current
    restored = service()
    restored.store.snapshot = deepcopy(source.store.snapshot)
    assert restored.current(NETWORK) == current
    assert current["entries"] == [{"record": row, "recordedAt": 10}]
    for invalid, error in ((dict(row, seq=3), HistoryConflict),
                           (dict(row, sig="different"), HistoryConflict),
                           (dict(row, seq=True), AdmissionRejected)):
        with pytest.raises(error):
            source.append(NETWORK, invalid, None)
    assert source.current(NETWORK) == current


def test_cancel_signature_and_live_authority_are_checked_before_commit():
    source = service()
    source.enroll(NETWORK, GENESIS)
    row = {"kind": "network-cancel", "seq": 1, "sig": "valid", "subject": "subject", "signer": "key"}
    authority = Mock(side_effect=PermissionError)
    with pytest.raises(AdmissionRejected):
        source.append(NETWORK, dict(row, sig="invalid"), authority)
    authority.assert_not_called()
    with pytest.raises(PermissionError):
        source.append(NETWORK, row, authority)
    assert source.current(NETWORK)["entries"] == []
    authority.side_effect = None
    outcome = source.append(NETWORK, row, authority)
    authority.assert_called_with(NETWORK, "subject")
    assert outcome["entries"] == [{"record": row, "recordedAt": 10, "adminSigner": "key"}]
    assert source.current(NETWORK) == outcome
    assert source.append(NETWORK, row, None) == outcome


def test_stalled_commit_rolls_back_without_backdating_publication():
    source = service()
    source.enroll(NETWORK, GENESIS)
    source.clock = Mock(side_effect=[10, 11])
    with pytest.raises(HistoryConflict):
        source.append(NETWORK, {"kind": "network-recovery", "seq": 1, "sig": "valid"}, None)
    assert source.store.read()[1] == []
