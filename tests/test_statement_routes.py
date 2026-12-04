"""HTTP adapter contract; CI only, no live provider or identity mutation."""
import asyncio
import threading
from types import SimpleNamespace
from uuid import uuid4
import httpx
import pytest
from fastapi import FastAPI
from acl_service.interfaces.api.statement_routes import NATIVE_VAULT_READ, NATIVE_VAULT_SCOPE, router, StatementBinding
from acl_service.interfaces.api.delegation_routes import router as delegation_router
from acl_service.deps import get_current_user, require_matched_tenant
from acl_service.domain.history_store import AdmissionRejected
from test_forum_commit import publication


@pytest.mark.asyncio
async def test_publication_checks_current_authority_before_and_after_plane():
    tenant = uuid4()
    actor = SimpleNamespace(sub='s3rch', scopes=['acl:statements:write'])
    calls = []
    revoke_on_decision = False
    refused = False
    proof = publication()

    def authorize(scope, body, guard):
        guard()
        assert scope == 'forum' and body == proof
        calls.append('authority')
        if refused:
            raise AdmissionRejected('Delegation revoked')

    async def plane(body):
        nonlocal refused
        assert body == proof
        calls.append('plane')
        refused = revoke_on_decision

    source = SimpleNamespace(tenant=str(tenant), production_ready=True)
    delegation = SimpleNamespace(authorize_publication=authorize)
    app = FastAPI()
    app.include_router(router)
    app.state.statement_bindings = {
        (tenant, actor.sub, 'forum'): StatementBinding('forum', source, forum_publication=plane,
                                                       delegation_source=delegation),
        (tenant, actor.sub, 'disabled'): StatementBinding('disabled', source),
    }
    app.state.statement_slots = asyncio.Semaphore(1)
    app.state.rate_limiter = SimpleNamespace(allow=lambda *_: True)
    app.dependency_overrides[get_current_user] = lambda: actor
    app.dependency_overrides[require_matched_tenant] = lambda: tenant
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://owner') as client:
        route = '/acl/sociacl/statements/forum/forum-publication'
        actor.sub = 'other-service'
        assert (await client.post(route, json=proof)).status_code == 403
        actor.sub = 's3rch'
        actor.scopes = ['acl:statements:read']
        assert (await client.post(route, json=proof)).status_code == 403
        actor.scopes = ['acl:statements:write']
        assert (await client.post(route.replace('/forum/', '/disabled/'), json=proof)).status_code == 503
        assert (await client.post(route, json={**proof, 'tenant_id': str(uuid4())})).status_code == 400
        assert (await client.post(route, json={**proof, 'digest': 'not-a-sha256'})).status_code == 400
        assert (await client.post(route, json={**proof, 'digest': 'a' * 2048})).status_code == 413
        assert not calls

        accepted = await client.post(route, json=proof)
        assert accepted.status_code == 200
        assert accepted.json() == {'version': 1, 'digest': proof['digest']}
        assert accepted.headers['cache-control'] == 'private, no-store'
        assert calls == ['authority', 'plane', 'authority']

        calls.clear()
        revoke_on_decision = True
        assert (await client.post(route, json=proof)).status_code == 403
        assert calls == ['authority', 'plane', 'authority']
        calls.clear()
        assert (await client.post(route, json=proof)).status_code == 403
        assert calls == ['authority']

@pytest.mark.asyncio
async def test_vault_permission_reads_only_the_bound_vault_snapshot():
    tenant = uuid4()
    actor = SimpleNamespace(sub='service', scopes=[NATIVE_VAULT_READ])
    source = SimpleNamespace(tenant=str(tenant), production_ready=True,
                             read=lambda *_: {'snapshot': {}, 'fence': 'a' * 64})
    app = FastAPI()
    app.include_router(router)
    app.state.statement_bindings = {
        (tenant, actor.sub, scope): StatementBinding(scope, source)
        for scope in (NATIVE_VAULT_SCOPE, 'forum')
    }
    app.state.statement_slots = asyncio.Semaphore(1)
    app.state.rate_limiter = SimpleNamespace(allow=lambda *_: True)
    app.dependency_overrides[get_current_user] = lambda: actor
    app.dependency_overrides[require_matched_tenant] = lambda: tenant
    path = '/acl/sociacl/statements/'
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://owner') as client:
        body = {'evaluatedAt': 100}
        assert (await client.post(path + NATIVE_VAULT_SCOPE + '/snapshot', json=body)).status_code == 200
        assert (await client.post(path + NATIVE_VAULT_SCOPE + '/append', json=body)).status_code == 403
        assert (await client.post(path + 'forum/snapshot', json=body)).status_code == 403
        actor.sub = 'unbound'
        assert (await client.post(path + NATIVE_VAULT_SCOPE + '/snapshot', json=body)).status_code == 403

@pytest.mark.asyncio
async def test_signup_requires_the_tenant_service_binding_and_signup_permission():
    tenant = uuid4()
    actor = SimpleNamespace(sub='s3rch-test', scopes=['acl:statements:write'])
    calls = []
    witness = object()

    def enroll(scope, body, configured_witness, guard):
        guard()
        calls.append((scope, body, configured_witness))
        return True

    source = SimpleNamespace(tenant=str(tenant), production_ready=True, enroll_test_signup=enroll)
    app = FastAPI()
    app.include_router(router)
    app.state.statement_bindings = {
        (tenant, actor.sub, 'forum'): StatementBinding('forum', source, test_signup=witness),
        (tenant, actor.sub, 'other'): StatementBinding('other', source),
    }
    app.state.statement_slots = asyncio.Semaphore(1)
    app.state.rate_limiter = SimpleNamespace(allow=lambda *_: True)
    app.dependency_overrides[get_current_user] = lambda: actor
    app.dependency_overrides[require_matched_tenant] = lambda: tenant
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://owner') as client:
        route = '/acl/sociacl/statements/forum/test-signup'
        assert (await client.post(route, json={})).status_code == 403
        actor.scopes = ['acl:statements:test-signup']
        assert (await client.post(route.replace('/forum/', '/other/'), json={})).status_code == 403
        actor.sub = 'browser'
        assert (await client.post(route, json={})).status_code == 403
        actor.sub = 's3rch-test'
        source.tenant = str(uuid4())
        assert (await client.post(route, json={})).status_code == 403
        source.tenant = str(tenant)
        assert (await client.post(route, json={'oversized': 'x' * 4096})).status_code == 413
        assert not calls
        result = await client.post(route, json={'body': 'forwarded'})
        assert result.status_code == 200 and result.json() == {'created': True}
        assert calls == [('forum', {'body': 'forwarded'}, witness)]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["statement", "delegation"])
async def test_binding_body_and_source_contract(kind):
    permissions = [f"acl:{kind}s:read", f"acl:{kind}s:write"]
    tenant = uuid4(); calls = []; actor = SimpleNamespace(sub='service', scopes=permissions)
    class Source:
        production_ready = True
        def read(self, scope, at, guard):
            guard(); calls.append((scope, at)); return {'snapshot': {}, 'fence': 'a'*64}
        def append(self, scope, at, fence, rows, guard):
            guard(); calls.append((scope, at, fence, rows)); return True
    source = Source(); source.tenant = str(tenant)
    app = FastAPI(); app.include_router(router if kind == "statement" else delegation_router)
    app.state.statement_bindings = {(tenant, 'service', 'forum'): StatementBinding('forum', source)}
    app.state.statement_slots = asyncio.Semaphore(2)
    app.state.rate_limiter = SimpleNamespace(allow=lambda *a: True)
    app.dependency_overrides[get_current_user] = lambda: actor
    app.dependency_overrides[require_matched_tenant] = lambda: tenant
    if kind == 'delegation':
        app.state.delegation_bindings = app.state.statement_bindings
        app.state.delegation_slots = app.state.statement_slots
    path = f'/acl/sociacl/{kind}s/forum/'
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://owner') as client:
        actor.sub = 'browser'
        assert (await client.post(path+'snapshot', json={'evaluatedAt':100})).status_code == 403
        actor.sub = 'service'
        source.production_ready = False
        assert (await client.post(path+'snapshot', json={'evaluatedAt':100})).status_code == 503
        source.production_ready = True
        actor.scopes = ["acl:delegations:read" if kind == "statement" else "acl:statements:read"]
        assert (await client.post(path+'snapshot', json={'evaluatedAt':100})).status_code == 403
        actor.scopes = permissions
        for raw in [b'{"evaluatedAt":100,"evaluatedAt":101}', b'{"evaluatedAt":true}', b'{"evaluatedAt":100,"history":{}}']:
            assert (await client.post(path+'snapshot', content=raw, headers={'Content-Type':'application/json'})).status_code == 400
        assert not calls
        read = await client.post(path+'snapshot', json={'evaluatedAt':100})
        assert read.status_code == 200 and read.headers['cache-control'] == 'private, no-store'
        assert (await client.post(path+'append', json={'evaluatedAt':100,'fence':read.json()['fence'],'rows':[{}]})).json() == {'ok':True}
        source.tenant = str(uuid4())
        assert (await client.post(path+'snapshot', json={'evaluatedAt':100})).status_code == 403

@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["statement", "delegation"])
async def test_timed_out_threads_keep_capacity_until_stopped(kind):
    permissions = [f"acl:{kind}s:read", f"acl:{kind}s:write"]
    tenant = uuid4(); release = threading.Event(); started = threading.Event()
    class Source:
        production_ready = True
        def read(self, scope, at, guard):
            started.set(); release.wait(5); guard(); return {}
    source = Source(); source.tenant = str(tenant)
    app = FastAPI(); app.include_router(router if kind == "statement" else delegation_router)
    app.state.statement_bindings = {(tenant,'service','forum'):StatementBinding('forum',source)}
    app.state.statement_slots = asyncio.Semaphore(1)
    app.state.rate_limiter = SimpleNamespace(allow=lambda *a:True)
    app.dependency_overrides[get_current_user] = lambda:SimpleNamespace(sub='service', scopes=permissions)
    app.dependency_overrides[require_matched_tenant] = lambda:tenant
    if kind == 'delegation':
        app.state.delegation_bindings = app.state.statement_bindings
        app.state.delegation_slots = app.state.statement_slots
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://owner') as client:
        try:
            response = await client.post(f'/acl/sociacl/{kind}s/forum/snapshot',json={'evaluatedAt':100})
            assert response.status_code == 503 and started.is_set()
            assert (await client.post(f'/acl/sociacl/{kind}s/forum/snapshot',json={'evaluatedAt':100})).status_code == 429
        finally: release.set()
        for _ in range(100):
            if not app.state.statement_slots.locked(): break
            await asyncio.sleep(.01)
        assert not app.state.statement_slots.locked()


@pytest.mark.asyncio
async def test_owner_chain_floor_transport_uses_statement_identity_and_scope():
    from acl_service.domain.history_store import HistoryConflict
    from acl_service.infrastructure.forum_owner_chain_floor import OwnerChainFloor

    tenant = uuid4()
    eligible = tenant
    actor = SimpleNamespace(sub='service', scopes=['acl:statements:read'])
    calls = []
    floor = OwnerChainFloor(1, 2, 'a' * 64)

    def read(scope, principals, guard):
        guard()
        calls.append((scope, principals))
        return [floor if principal == 'owner' else None for principal in principals]

    def advance(scope, changes, guard):
        guard()
        calls.append((scope, changes))
        if changes[0][1] is None:
            raise HistoryConflict()

    app = FastAPI()
    app.include_router(router)
    app.state.statement_bindings = {
        (tenant, 'service', 'forum'): StatementBinding(
            'forum', SimpleNamespace(tenant=str(tenant), production_ready=True),
            owner_chain_floors=SimpleNamespace(read=read, advance=advance)),
    }
    app.state.statement_slots = asyncio.Semaphore(2)
    app.state.rate_limiter = SimpleNamespace(allow=lambda *args: True)
    app.dependency_overrides[get_current_user] = lambda: actor
    app.dependency_overrides[require_matched_tenant] = lambda: eligible
    path = '/acl/sociacl/statements'
    read_path = path + '/forum/owner-chain-floor-read'
    advance_path = path + '/forum/owner-chain-floor-advance'
    body = {'principal': 'owner', 'expectedPrev': None, 'next': floor.to_json()}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://owner') as client:
        assert (await client.post(read_path.replace('/forum/', '/other/'), json={'principal': 'owner'})).status_code == 403
        eligible = uuid4()
        assert (await client.post(read_path, json={'principal': 'owner'})).status_code == 403
        eligible = tenant
        assert (await client.post(advance_path, json=body)).status_code == 403
        actor.scopes = ['acl:statements:write']
        assert (await client.post(read_path, json={'principal': 'owner'})).status_code == 403
        actor.scopes = ['acl:statements:read', 'acl:statements:write']
        assert (await client.post(read_path, json={'principal': 'owner', 'tenant': str(uuid4())})).status_code == 400
        assert (await client.post(advance_path, json={**body, 'next': {**floor.to_json(), 'minSeq': True}})).status_code == 400
        assert not calls
        reply = await client.post(read_path, json={'principal': 'owner'})
        assert reply.json() == {'initialized': True, 'floor': floor.to_json()}
        assert reply.headers['cache-control'] == 'private, no-store'
        assert (await client.post(read_path, json={'principal': 'missing'})).json() == {'initialized': True, 'floor': None}
        batched = read_path.replace('floor-read', 'floors-read')
        assert (await client.post(batched, json={'principals': ['owner', 'owner']})).status_code == 400
        assert (await client.post(batched, json={'principals': ['missing', 'owner']})).json() == {
            'initialized': True, 'floors': [None, floor.to_json()],
        }
        assert (await client.post(advance_path, json=body)).status_code == 409
        assert (await client.post(advance_path, json={**body, 'expectedPrev': floor.to_json()})).json() == {'ok': True}
