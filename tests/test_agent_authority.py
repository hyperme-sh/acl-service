"""Service-only Plane agent lookup contract."""
import asyncio
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

from auth_service.deps import get_access_token_claims
from fastapi import FastAPI
import httpx
import pytest

from acl_service.deps import get_current_user, require_matched_tenant
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure import agent_authority as authority
from acl_service.interfaces.api.agent_authority_routes import router

FORUM = "forum_p_" + "a"*192 + "_" + "b"*32
SELECTOR = dict(forum=FORUM, delegationId="c"*64)
AUDIENCE = "https://s3r.ch"
GRANT = dict(agent="agent", principal="owner", expiresAt=180, scopes=["forum:read"])


@pytest.fixture
def domain(monkeypatch):
    tenant = uuid4()
    issuer = Mock(spec=authority.IssuerCredentials, tenant=str(tenant), source=str(uuid4()))
    issuer.policy_at = Mock(return_value={"trust": {"policy": {}}, "until": 170})
    bindings = {(tenant, "issuer"): SimpleNamespace(source=issuer)}
    for name, value in dict(S3RCH_AGENT_ACL_SUBJECT="service", S3RCH_AGENT_AUDIENCE=AUDIENCE,
                            S3RCH_AGENT_FORUM_SCOPE="agents", S3RCH_AGENT_PARENT_FORUM=FORUM,
                            S3RCH_ACL_ISSUER_SUBJECT="issuer", S3RCH_SPANOPTICON_TENANT_ID=str(tenant)).items():
        monkeypatch.setenv(name, value)
    config = authority.binding(bindings, tenant, "service")
    return SimpleNamespace(config=config, bindings=bindings, tenant=tenant)


def test_lookup_confirms_only_current_authority(monkeypatch, domain):
    monkeypatch.setattr(authority, "time", SimpleNamespace(time=lambda: 123))
    row = dict(revision=1, checkpoint="f"*64, authorityDigest="d"*64, accounts=[], floors={})
    advanced = {"owner": {"headSeq": 1}}
    saved = row | {"floors": advanced}
    def request(operation, context, **values):
        if operation == "statements/read":
            return row
        assert operation == "statements/commit"
        # Plane committed in time, but the confirmation arrived at expiry.
        authority.time.time = lambda: values["deadline"]
        return saved

    call = Mock(side_effect=request)
    monkeypatch.setattr(authority.plane_journal, "request", call)
    monkeypatch.setattr(authority, "_decode", lambda *_: ({"policy": {"policy": {}}, "policyUntil": 132}, None, None))
    monkeypatch.setattr(authority, "_accounts", lambda _: ({"owner": {}}, {"owner": 0}))
    verify = Mock(return_value=dict(grant=GRANT, floors=advanced))
    monkeypatch.setattr(authority, "_verify", verify)
    monkeypatch.setattr(authority.time, "time", Mock(side_effect=[123, 124, 125, 126]))
    result = authority.resolve(domain.config, SELECTOR, Mock())
    monkeypatch.setattr(authority.time, "time", lambda: 123)
    assert result == dict(GRANT, **SELECTOR, tenant=str(domain.tenant), source=domain.config.issuer.source,
                          scope="agents", version=1, audience=AUDIENCE, evaluatedAt=123)
    assert call.call_args.args[0] == "statements/commit"
    assert call.call_args.kwargs == dict(deadline=132, scope="agents", expectedRevision=1, expectedCheckpoint="f"*64,
                                         expectedFloors={}, floors=advanced, authorityDigest="d"*64)
    assert call.call_count == 2
    call.side_effect = [row, saved | {"revision": 2}]
    with pytest.raises(HistoryConflict):
        authority.resolve(domain.config, SELECTOR, Mock())
    call.side_effect = [row]
    verify.side_effect = AdmissionRejected("revoked")
    with pytest.raises(AdmissionRejected):
        authority.resolve(domain.config, SELECTOR, Mock())
    assert call.call_args.args[0] == "statements/read"


@pytest.mark.asyncio
async def test_private_service_subject_and_binding(monkeypatch, domain):
    app = FastAPI()
    app.include_router(router)
    state = app.state
    state.credential_bindings = domain.bindings
    state.rate_limiter = SimpleNamespace(allow=lambda *_: True)
    state.agent_authority_slots = asyncio.Semaphore(2)
    user = SimpleNamespace(sub="service", scopes=["acl:delegations:read"])
    claims = dict(azp="controlplane-api-key", spanopticon_auth="api_key")
    app.dependency_overrides[require_matched_tenant] = lambda: domain.tenant
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_access_token_claims] = lambda: claims
    resolver = Mock(return_value=GRANT)
    monkeypatch.setattr(authority, "resolve", resolver)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://acl") as client:
        async def send(**fields):
            return await client.post("/acl/sociacl/agent-authority/read", json=SELECTOR | fields)
        response = await send()
        assert response.json() == GRANT and "no-store" in response.headers["cache-control"]
        assert (await send(scope="other")).status_code == 400
        user.sub = "issuer"
        assert (await send()).status_code == 403
        user.sub = "service"
        state.credential_bindings = None
        assert (await send()).status_code == 503
        claims["azp"] = "s3rch-web"
        assert (await send()).status_code == 403
        resolver.assert_called_once()


def test_squad_selects_only_verified_grant_without_writes(monkeypatch, domain):
    import base64
    import hashlib
    from uuid import UUID
    from acl_service.plane_startup import TEST_TENANT, ISSUER_SUBJECT

    tenant = UUID(TEST_TENANT)
    issuer = domain.config.issuer
    issuer.tenant = TEST_TENANT
    bindings = {(tenant, ISSUER_SUBJECT): SimpleNamespace(source=issuer)}
    owner = ".".join([base64.urlsafe_b64encode(bytes.fromhex("a"*96)).decode()] * 2)
    scope = "squad_" + hashlib.sha256(owner.encode()).hexdigest() + "_" + FORUM[-32:]
    monkeypatch.setenv("S3RCH_PLANE_ACL_SUBJECT", "invalid")
    with pytest.raises(RuntimeError):
        authority.squad_binding(bindings, tenant, "invalid", scope, SELECTOR)
    monkeypatch.setenv("S3RCH_PLANE_ACL_SUBJECT", "test-s3rch-plane")
    for subject, key in (("service", scope), ("test-s3rch-plane", scope[:-1] + "0")):
        with pytest.raises(AdmissionRejected):
            authority.squad_binding(bindings, tenant, subject, key, SELECTOR)
    config = authority.squad_binding(bindings, tenant, "test-s3rch-plane", scope, SELECTOR)
    monkeypatch.setattr(authority, "time", SimpleNamespace(time=lambda: 123))
    row = dict(accounts=[], floors={}, revision=1)
    call = Mock(return_value=row)
    monkeypatch.setattr(authority.plane_journal, "request", call)
    monkeypatch.setattr(authority, "_decode", lambda *_: ({"policy": {"policy": {}}, "policyUntil": 132}, None, None))
    monkeypatch.setattr(authority, "_accounts", lambda _: ({owner: {}}, {owner: 0}))
    record = dict(GRANT, sig="signed")
    verify = Mock(return_value=dict(grant=GRANT, floors={}, currentKey="successor", record=record))
    monkeypatch.setattr(authority, "_verify", verify)
    result = authority.resolve(config, SELECTOR, Mock())
    assert result["snapshot"] == dict(currentKey="successor", completeThrough=123, audience="https://test.s3r.ch",
                                     rows=[dict(kind="delegation", record=record)])
    assert verify.call_args.args[4] == dict(SELECTOR, includeRecord=True)
    assert [c.args[0] for c in call.call_args_list] == ["statements/delegation-read"] * 2
    # A read-only confirmation still has to be fresh when ACL returns it.
    monkeypatch.setattr(authority.time, "time", Mock(side_effect=[123, 124, 125, 126, 132]))
    with pytest.raises(HistoryConflict):
        authority.resolve(config, SELECTOR, Mock())
    monkeypatch.setattr(authority.time, "time", lambda: 123)
    call.side_effect = [row, row | {"revision": 2}]
    with pytest.raises(HistoryConflict):
        authority.resolve(config, SELECTOR, Mock())


@pytest.mark.asyncio
async def test_plane_snapshot_requires_matching_read_only_service(monkeypatch, domain, caplog):
    from acl_service.interfaces.api.agent_authority_routes import squad_router

    app = FastAPI()
    app.include_router(squad_router)
    app.state.credential_bindings = domain.bindings
    app.state.rate_limiter = SimpleNamespace(allow=lambda *_: True)
    app.state.agent_authority_slots = asyncio.Semaphore(1)
    from acl_service.plane_startup import TEST_TENANT
    grant = Mock()
    monkeypatch.setattr("acl_service.interfaces.api.agent_authority_routes.require_service", grant)
    headers = {"X-Tenant-ID": TEST_TENANT, "Authorization": "Bearer service"}
    resolver = Mock(return_value={"snapshot": {"rows": []}})
    monkeypatch.setattr(authority, "resolve", resolver)
    monkeypatch.setattr(authority, "squad_binding", Mock(return_value=domain.config))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://acl") as client:
        path = "/internal/plane/scope/"
        app.state.rate_limiter.allow = Mock(return_value=False)
        assert (await client.post(path + "snapshot", headers=headers, json=SELECTOR)).status_code == 429
        grant.assert_not_called()
        app.state.rate_limiter.allow.return_value = True
        async with app.state.agent_authority_slots:
            assert (await client.post(path + "snapshot", headers=headers, json=SELECTOR)).status_code == 429
            grant.assert_not_called()
        from fastapi import HTTPException
        from acl_service.staged_identity import PLANE_SUBJECT
        quota = app.state.rate_limiter.allow
        quota.reset_mock()
        grant.side_effect = HTTPException(401, "Invalid service grant")
        assert (await client.post(path + "snapshot", headers=headers, json=SELECTOR)).status_code == 401
        assert quota.call_count == 1
        assert quota.call_args.args[1] == "squad-preauth:127.0.0.1"
        grant.side_effect = None
        quota.side_effect = lambda tenant, bucket: bucket != PLANE_SUBJECT
        assert (await client.post(path + "snapshot", headers=headers, json=SELECTOR)).status_code == 429
        resolver.assert_not_called()
        quota.side_effect = None
        assert (await client.post(path + "snapshot", headers=headers, json=SELECTOR)).status_code == 200
        assert quota.call_args.args[1] == PLANE_SUBJECT
        assert (await client.post(path + "append", headers=headers, json=SELECTOR)).status_code == 404
        for change in ({"X-Tenant-ID": str(domain.tenant)}, {"X-Api-Key": "a"*64}, {"Origin": AUDIENCE}):
            response = await client.post(path + "snapshot", headers=headers | change, json=SELECTOR)
            assert response.status_code == 403
        resolver.assert_called_once()
        assert grant.call_args.args[1:] == ("svc-plane", "acl", "acl.squad.lookup")


@pytest.mark.asyncio
async def test_cancelled_snapshot_keeps_slot_until_validation_finishes(monkeypatch):
    from acl_service.interfaces.api import agent_authority_routes as routes
    from acl_service.staged_identity import TEST_TENANT

    app = FastAPI()
    app.include_router(routes.squad_router)
    app.state.rate_limiter = SimpleNamespace(allow=lambda *_: True)
    slots = app.state.agent_authority_slots = asyncio.Semaphore(1)
    entered, finish = asyncio.Event(), asyncio.Event()

    async def validation(fn, *args):
        assert fn is routes.require_service
        entered.set()
        await finish.wait()

    monkeypatch.setattr(routes.asyncio, "to_thread", validation)
    headers = {"X-Tenant-ID": TEST_TENANT, "Authorization": "Bearer fixture"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://acl") as client:
        task = asyncio.create_task(client.post("/internal/plane/scope/snapshot", headers=headers, json=SELECTOR))
        try:
            await asyncio.wait_for(entered.wait(), 2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert slots.locked()
        finally:
            finish.set()
        await asyncio.wait_for(slots.acquire(), 2)
        slots.release()
