"""Offline ACL service contracts with an isolated Plane transport."""
import json
from types import SimpleNamespace
from uuid import uuid4

from fastapi import FastAPI, HTTPException
import httpx
import pytest

from acl_service.deps import get_current_user, require_matched_tenant
from acl_service.infrastructure import plane_policy as plane
from acl_service.interfaces.api import routes, events


@pytest.fixture
def binding(monkeypatch):
    tenant = uuid4()
    monkeypatch.delenv("STARTUP_IDENTITY_ENABLED", raising=False)
    monkeypatch.setenv("ACL_POLICY_STORE", "plane")
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    for role in (plane.READ, plane.WRITE, plane.CREATED):
        monkeypatch.setenv(role, uuid4().hex)
    store = plane.configured_store()
    app = FastAPI()
    app.include_router(routes.router)
    app.include_router(events.router)
    app.state.policy_store = app.state.event_consumer = store
    app.dependency_overrides[require_matched_tenant] = lambda: tenant
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(sub="manager")
    calls, replies = [], []

    def send(request):
        assert request.url.host == "plane.invalid"
        assert request.headers["x-tenant-id"] == str(tenant)
        operation = request.url.path.split("/acl/")[1]
        role = {"policies/list": plane.READ, "user-created": plane.CREATED}.get(operation, plane.WRITE)
        assert request.headers["authorization"] == "Bearer " + store.tokens[role]
        calls.append((operation, json.loads(request.content)))
        if role == plane.CREATED:
            assert request.headers["idempotency-key"] == calls[-1][1]["event_id"]
        return replies.pop(0)

    client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(send), **kw))
    return app, tenant, calls, replies


def rule(i, subject, resource, action):
    return dict(id=i, ptype="p", v0=subject, v1=resource, v2=action, v3=None, v4=None, v5=None)


@pytest.mark.asyncio
async def test_policy_routes_and_permission_checks(binding):
    app, tenant, calls, replies = binding
    manager = rule(1, "user:manager", "/acl/policies", "manage")
    grant = rule(2, "alice", "profile", "read")
    body = dict(ptype="p", rule=["alice", "profile", "read"])
    ok = lambda **values: httpx.Response(200, json=dict(tenant_id=str(tenant), **values))
    replies.extend([ok(rules=[manager]), ok(rule=grant), ok(rules=[manager, grant]),
                    ok(rules=[grant]), ok(rules=[manager]), ok(rule=grant), ok(rules=[])])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://unit") as client:
        assert (await client.post("/acl/policies", json=body)).json() == grant
        assert calls[1] == ("policies/add", dict(body, tenant_id=str(tenant), actor_sub="manager"))
        assert (await client.get("/acl/policies")).json() == [manager, grant]
        check = dict(sub="alice", obj="profile", act="read")
        assert (await client.post("/acl/enforce", json=check)).json() == {"allow": True}
        assert (await client.request("DELETE", "/acl/policies", json=body)).status_code == 204
        assert calls[-1][0] == "policies/remove"
        assert (await client.post("/acl/enforce", json=check)).json() == {"allow": False}
    assert not replies


@pytest.mark.asyncio
async def test_event_identity_and_commit_ack(binding, monkeypatch, tmp_path):
    app, tenant, calls, replies = binding
    token = uuid4().hex
    path = tmp_path / "producer.json"
    path.write_text(json.dumps({"user-service": token}))
    monkeypatch.setenv("EVENT_PRODUCER_TOKENS_FILE", str(path))
    event = str(uuid4())
    body = dict(event_id=event, envelope=dict(tenant_id=str(tenant), occurred_at="2026-01-01T00:00:00Z",
                service="user-service", event_type="user.created.v1",
                payload=dict(tenant_id=str(tenant), user_id=str(uuid4()), email="unit@example.com")))
    headers = {"Authorization": "Bearer " + token, "Idempotency-Key": event}
    ack = dict(event_id=event, committed=True, duplicate=True)
    replies.extend([httpx.Response(200, json=ack), httpx.Response(200, json=dict(ack, committed=False)),
                    httpx.Response(409)])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://unit") as client:
        assert (await client.post("/internal/events", json=body, headers=headers)).json() == ack
        assert calls[0] == ("user-created", body)
        for status in (503, 409):
            assert (await client.post("/internal/events", json=body, headers=headers)).status_code == status


def test_refuse_malformed_snapshots_and_bindings(binding, monkeypatch):
    app, tenant, _, replies = binding
    row = rule(1, "alice", "profile", "read")
    for data in (dict(tenant_id=str(uuid4()), rules=[]), dict(tenant_id=str(tenant), rules=[row, row]),
                 dict(tenant_id=str(tenant), rules=[dict(row, id=True)])):
        replies.append(httpx.Response(200, json=data))
        with pytest.raises(HTTPException) as error:
            app.state.policy_store.list_rules(tenant)
        assert error.value.status_code == 503
    monkeypatch.setenv("STARTUP_IDENTITY_ENABLED", "1")
    with pytest.raises(ValueError):
        plane.configured_store()
    monkeypatch.delenv("STARTUP_IDENTITY_ENABLED")
    monkeypatch.delenv(plane.CREATED)
    with pytest.raises(ValueError):
        plane.configured_store()
