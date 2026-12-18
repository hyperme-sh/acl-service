import json
from uuid import uuid4

import httpx
import pytest

from acl_service.infrastructure.keyring_state_repo import PlaneKeyringStore, StoreRejected

P = "a" * 64 + "." + "b" * 64


@pytest.fixture
def peer(monkeypatch):
    token = uuid4().hex
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_ACL_KEYRING_TOKEN", token)
    calls = []
    row = {"principal": P, "state": None}

    def respond(request):
        assert request.headers["authorization"] == "Bearer " + token
        assert request.url.host == "plane.invalid"
        calls.append((request.url.path.split("/")[-1], json.loads(request.content)))
        if row.get("lost"):
            raise httpx.ReadTimeout("ambiguous")
        return httpx.Response(row.get("status", 200), json=row)

    client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(respond), **kw))
    return PlaneKeyringStore(), calls, row


def test_read_observe_and_change(peer):
    store, calls, row = peer
    assert store.read_state(P) is None
    row["state"] = dict(head_floor=4, recovery_generation=0, wrap_generation=0, recovery="", wraps="")
    assert store.observe_verified_head(P, 4).head_floor == 4
    row["state"].update(wrap_generation=1, wraps="ff")
    assert store.compare_and_swap_verified(P, head=4, kind="wraps", expected_generation=0, payload=b"\xff").wraps == b"\xff"
    assert [action for action, _ in calls] == ["read", "observe", "change"]
    assert calls[-1][1]["ciphertext"] == "ff"


@pytest.mark.parametrize("bad", [{"status": 409}, {"lost": True}, {"principal": "wrong"}, {"state": None}])
def test_no_retry(peer, bad):
    store, calls, row = peer
    row.update(bad)
    with pytest.raises(StoreRejected):
        store.compare_and_swap_verified(P, head=1, kind="recovery", expected_generation=0, payload=b"")
    assert len(calls) == 1


def test_bad_generation_is_rejected(peer):
    store, calls, row = peer
    row["state"] = dict(head_floor=2, recovery_generation=2, wrap_generation=0, recovery="", wraps="")
    with pytest.raises(StoreRejected):
        store.compare_and_swap_verified(P, head=2, kind="recovery", expected_generation=0, payload=b"")
    with pytest.raises(StoreRejected):
        store.observe_verified_head(P, True)
    assert len(calls) == 1
