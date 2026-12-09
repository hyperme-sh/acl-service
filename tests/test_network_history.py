from contextlib import contextmanager
from copy import deepcopy
from unittest.mock import Mock

import pytest

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.domain.network_history import NetworkHistory, NetworkJournal, NetworkNotEnrolled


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

    def founder(self):
        return self.snapshot.founder if self.snapshot else None

    def read(self):
        return self.snapshot

    def enroll(self, record, founder, head):
        self.snapshot = NetworkJournal(record["principal"], founder, record, [], {"headSeq": 0, "headId": head})

    def append(self, entry, seq, head):
        self.snapshot.entries.append(entry)
        self.snapshot.floor = {"headSeq": seq, "headId": head}


def verifier(genesis, entries, context):
    if type(genesis.get("v")) is not int or genesis != GENESIS or context["founderKey"] != "founder":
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
    retry = source.enroll(NETWORK, dict(reversed(tuple(GENESIS.items()))))
    assert retry == genesis_view
    with pytest.raises(AdmissionRejected):
        source.enroll(NETWORK, dict(GENESIS, v=True))
    row = {"kind": "network-rotate", "seq": 1, "sig": "valid"}
    current = source.append(NETWORK, row, None)
    retry = source.append(NETWORK, row, None)
    assert retry == current
    restored = service()
    restored.founders = {}
    restored.store.snapshot = deepcopy(source.store.snapshot)
    assert restored.current(NETWORK) == current
    assert restored.enroll(NETWORK, GENESIS) == current
    assert current["entries"] == [{"record": row, "recordedAt": 10}]
    for invalid, error in ((dict(row, seq=3), HistoryConflict),
                           (dict(row, sig="different"), HistoryConflict),
                           (dict(row, seq=True), AdmissionRejected)):
        with pytest.raises(error):
            source.append(NETWORK, invalid, None)
    assert source.current(NETWORK) == current


def test_gateways_lookup_prefers_enrolled_founder_and_refuses_unknown_network():
    source = service()
    result = {"principal": NETWORK, "founderKey": "founder"}
    assert source.founder(NETWORK) == result
    source.enroll(NETWORK, GENESIS)
    source.founders.clear()
    assert source.founder(NETWORK) == result
    source.founders[NETWORK] = "different-key"
    assert source.founder(NETWORK) == result
    with pytest.raises(NetworkNotEnrolled):
        service().founder("unknown")


def test_equivalent_resigning_keeps_original_bytes_and_founding_key():
    def checking(genesis, entries, context):
        if genesis.get("sig") not in ("original", "resigned"):
            raise AdmissionRejected()
        if context["founderKey"] != "founder":
            raise AdmissionRejected()
        return {"headSeq": 0, "headId": genesis["rootKey"], "recovery": None}
    source = NetworkHistory(Store(), {NETWORK: "founder"}, verifier=checking)
    record = {**GENESIS, "rootKey": "root", "sig": "original"}
    first = source.enroll(NETWORK, record)
    retry = source.enroll(NETWORK, dict(record, sig="resigned"))
    assert retry == first and source.store.read().genesis == record
    with pytest.raises(HistoryConflict):
        source.enroll(NETWORK, dict(record, rootKey="different"))
    with pytest.raises(AdmissionRejected):
        source.enroll(NETWORK, dict(record, sig="invalid"))
    source.founders[NETWORK] = "another-founder"
    with pytest.raises(HistoryConflict):
        source.enroll(NETWORK, record)
    assert source.current(NETWORK) == first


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
    retry = source.append(NETWORK, row, None)
    assert retry == outcome


def test_publication_time_is_assigned_after_verification():
    source = service()
    source.enroll(NETWORK, GENESIS)
    source.clock = Mock(side_effect=[10, 20, 20])
    view = source.append(NETWORK, {"kind": "network-recovery", "seq": 1, "sig": "valid"}, None)
    assert view["entries"][0]["recordedAt"] == 20


def test_cancel_cannot_win_if_user_returns_after_deadline():
    source = service()
    source.enroll(NETWORK, GENESIS)
    source.clock = Mock(side_effect=[10, 12])
    def with_deadline(*args):
        result = verifier(*args)
        result["recovery"] = {"status": "pending", "endsAt": 12}
        return result
    source.verify = with_deadline
    row = {"kind": "network-cancel", "seq": 1, "sig": "valid", "subject": "admin", "signer": "key"}
    with pytest.raises(HistoryConflict):
        source.append(NETWORK, row, Mock())
    assert source.store.read().entries == []

def test_network_configuration_requires_a_p384_founder(monkeypatch):
    import base64
    import json
    from cryptography.hazmat.primitives.asymmetric import ec
    from acl_service.interfaces.api.network_history_routes import load_network_history

    def encode(curve):
        point = ec.derive_private_key(2, curve).public_key().public_numbers()
        width = (curve.key_size + 7) // 8
        return ".".join(base64.urlsafe_b64encode(n.to_bytes(width, "big")).rstrip(b"=").decode()
                        for n in (point.x, point.y))

    founder = encode(ec.SECP384R1())
    monkeypatch.setenv("ACL_NETWORK_FOUNDERS", json.dumps({NETWORK: founder}))
    assert load_network_history(None).founders[NETWORK] == founder
    for invalid in (encode(ec.SECP256R1()), "A" * 64 + "." + "A" * 64):
        monkeypatch.setenv("ACL_NETWORK_FOUNDERS", json.dumps({NETWORK: invalid}))
        with pytest.raises(ValueError, match="founding public keys"):
            load_network_history(None)
