import pytest
from fastapi import FastAPI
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
    return TestClient(app), source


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


def test_signed_body_rejects_client_clock_and_authority_and_duplicate_fields(transport):
    client, source = transport
    path = "/api/v1/acl/networks/example.test/records"
    assert client.post(path, json={"record": {}, "adminSigner": "mine"}).status_code == 422
    assert client.post(path, json={"record": {}, "recordedAt": 0}).status_code == 422
    assert client.post(path, content=b'{"record":{"v":1,"v":2}}', headers={"content-type":"application/json"}).status_code == 422
    source.append.assert_not_called()
    row = {"kind": "network-cancel"}
    source.append.side_effect = PermissionError()
    assert client.post(path, json={"record": row}).status_code == 403
    principal, record, _ = source.append.call_args.args
    assert (principal, record) == ("example.test", row)
    source.append.side_effect = NetworkHistoryUnavailable()
    assert client.post(path, json={"record": row}).status_code == 503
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
