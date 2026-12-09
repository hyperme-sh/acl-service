import pytest
from fastapi import FastAPI, HTTPException, Request
from types import SimpleNamespace

from acl_service.deps import get_current_user
from fastapi.testclient import TestClient
from unittest.mock import Mock

from acl_service.domain.history_store import HistoryConflict
from acl_service.domain.network_history import NetworkHistoryUnavailable, NetworkNotEnrolled
from acl_service.interfaces.api.network_history_routes import is_network_history_path, register_network_routes


@pytest.fixture
def transport():
    app = FastAPI()
    source = Mock()
    source.founders = {"example.test": "founder", "test/other": "founder"}
    app.state.network_history = source
    register_network_routes(app)

    def actor(request: Request):
        if request.headers.get("authorization") != "Bearer session":
            raise HTTPException(401)
        return SimpleNamespace(sub="current-admin")

    app.dependency_overrides[get_current_user] = actor
    with TestClient(app, headers={"authorization": "Bearer session"}) as client:
        yield client, source


def test_notice_checks_principal_and_reads_current_state(transport):
    client, source = transport
    source.current.return_value = {"principal": "example.test", "recovery": {"status": "pending", "endsAt": 259210}}
    base = "/api/v1/acl/networks/"
    assert client.get(base + "bad!/recovery").status_code == 404
    source.current.assert_not_called()
    response = client.get(base + "example.test/recovery")
    assert response.json() == source.current.return_value
    assert response.headers["cache-control"] == "no-store"
    assert client.get(base + "test/other/recovery").status_code == 200
    source.current.assert_called_with("test/other")
    source.current.side_effect = NetworkNotEnrolled()
    assert client.get(base + "example.test/recovery").status_code == 404


def test_signed_body_rejects_client_clock_and_authority_and_duplicate_fields(transport, monkeypatch):
    client, source = transport
    path = "/api/v1/acl/networks/example.test/records"
    assert client.post(path, json={"record": {}, "adminSigner": "mine"}).status_code == 422
    assert client.post(path, json={"record": {}, "recordedAt": 0}).status_code == 422
    assert client.post(path, content=b'{"record":{"v":1,"v":2}}', headers={"content-type":"application/json"}).status_code == 422
    source.append.assert_not_called()
    row = {"kind": "network-cancel", "subject": "current-admin"}
    assert client.post(path, json={"record": row}, headers={"authorization":"Bearer invalid"}).status_code == 401
    assert client.post(path, json={"record": {**row, "subject":"other"}}).status_code == 403
    source.append.assert_not_called()
    monkeypatch.setattr("acl_service.interfaces.api.network_history_routes.authorize_cancel", lambda *_: None)
    client.headers.update({"authorization": "Bearer session"})
    source.append.side_effect = PermissionError()
    assert client.post(path, json={"record": row}).status_code == 403
    principal, record, _ = source.append.call_args.args
    assert (principal, record) == ("example.test", row)
    source.append.side_effect = NetworkHistoryUnavailable()
    assert client.post(path.replace("example.test", "other.test"), json={"record": row}).status_code == 503
    source.enroll.side_effect = HistoryConflict()
    assert client.put(path.replace("records", "genesis"), json={"record": {}}).status_code == 409

def test_global_middlewares_exemption_is_scoped_to_exact_routes():
    prefix = "/api/v1/acl/networks/"
    assert is_network_history_path(prefix + "org/example/recovery", "GET")
    assert is_network_history_path(prefix + "tenant/records", "POST")
    assert not is_network_history_path(prefix + "n/genesis", "GET")
    assert not is_network_history_path(prefix + "n/other", "POST")
    assert not is_network_history_path("/other/n/records", "POST")


async def test_cancelled_reader_releases_slot_only_when_work_finishes(monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from acl_service.interfaces.api import network_history_routes as routes

    started, finish = asyncio.Event(), asyncio.Event()
    async def run(call, *args):
        started.set()
        await finish.wait()
        return {}
    monkeypatch.setattr(routes.asyncio, "to_thread", run)
    app = FastAPI()
    register_network_routes(app)
    request = SimpleNamespace(method="GET", app=app)
    work = asyncio.create_task(routes._response(request, lambda: None))
    await started.wait()
    work.cancel()
    with pytest.raises(asyncio.CancelledError):
        await work
    with pytest.raises(routes.HTTPException) as failure:
        await routes._response(request, lambda: None)
    assert failure.value.status_code == 429
    assert not app.state.network_write_slots.locked()
    finish.set()
    await asyncio.wait_for(app.state.network_read_slots.acquire(), timeout=1)


def test_admin_can_cancel_while_public_write_capacity_is_busy(transport, monkeypatch):
    import asyncio
    client, source = transport
    client.app.state.network_write_slots = asyncio.Semaphore(0)
    source.append.return_value = {"recovery": {"status": "cancelled"}}
    check = Mock(side_effect=[PermissionError(), None])
    monkeypatch.setattr("acl_service.interfaces.api.network_history_routes.authorize_cancel", check)
    path = "/api/v1/acl/networks/example.test/records"
    row = {"record": {"kind": "network-cancel", "subject": "current-admin"}}
    headers = {"authorization": "Bearer session"}
    assert client.put(path.replace("records", "genesis"), json={"record": {}}).status_code == 429
    assert client.post(path, json=row, headers=headers).status_code == 403
    source.append.assert_not_called()
    assert client.post(path, json=row, headers=headers).status_code == 200
    source.append.assert_called_once()

    client.app.state.network_check_subjects.add("current-admin")
    assert client.post(path, json=row, headers=headers).status_code == 429
    assert check.call_count == 2


def test_cancel_capacity_is_partitioned_and_expires_for_the_authenticated_pair(transport, monkeypatch):
    import asyncio
    client, source = transport
    state = client.app.state
    state.network_cancel_networks.add("busy.test")
    monkeypatch.setattr("acl_service.interfaces.api.network_history_routes.authorize_cancel", lambda *_: None)
    source.append.return_value = {"recovery": {"status": "cancelled"}}
    row = {"record": {"kind": "network-cancel", "subject": "current-admin"}}
    path = "/api/v1/acl/networks/{}/records"
    assert client.post(path.format("busy.test"), json=row).status_code == 429
    assert client.post(path.format("other.test"), json=row).status_code == 200
    assert client.post(path.format("other.test"), json=row).headers["Retry-After"] == "1"
    assert "other.test" not in state.network_cancel_networks
    assert client.post(path.format("third.test"), json=row).status_code == 200
    state.network_cancel_subjects.add("current-admin")
    assert client.post(path.format("fourth.test"), json=row).status_code == 429
    state.network_cancel_subjects.clear()
    state.network_cancel_slots = asyncio.Semaphore(0)
    assert client.post(path.format("fourth.test"), json=row).status_code == 429
    assert "fourth.test" not in state.network_cancel_networks
    assert not state.network_cancel_subjects
    assert source.append.call_count == 2


async def test_public_body_capacity_precedes_buffering_and_releases_on_disconnect(monkeypatch):
    import asyncio
    from acl_service.interfaces.api import network_history_routes as routes

    app = FastAPI()
    register_network_routes(app)
    request = SimpleNamespace(app=app)
    started = asyncio.Event()

    async def stalled(_request):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(routes, "_read_record", stalled)
    slots = asyncio.Semaphore(1)
    active = asyncio.create_task(routes._record(request, slots))
    await started.wait()
    with pytest.raises(HTTPException) as busy:
        await routes._record(request, slots)
    assert busy.value.status_code == 429
    assert not app.state.network_record_uploads.locked()
    active.cancel()
    with pytest.raises(asyncio.CancelledError):
        await active
    assert not slots.locked()
