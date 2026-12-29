"""ASGI browser contract with substituted native token and verifier results."""
import asyncio
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import httpx
import pytest
from fastapi import FastAPI
from auth_service import deps
from acl_service import browser, nightly
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure import browser_contacts, plane_journal
from acl_service.interfaces.api.contact_routes import router

TENANT = UUID('12345678-1234-1234-1234-123456789abc')
OWNER = 'a' * 64 + '.' + 'b' * 64
KEY = 'c' * 64 + '.' + 'd' * 64
ISSUER = 'https://issuer.example'
DIGEST = 'f' * 64
PATH = '/api/v1/acl/sociacl/contacts/'
HEADERS = {'Authorization': 'Bearer unit', 'X-Tenant-ID': str(TENANT)}


@pytest.fixture
def web(monkeypatch):
    monkeypatch.setenv('S3RCH_SPANOPTICON_TENANT_ID', str(TENANT))
    monkeypatch.setenv('S3RCH_ACL_ISSUER_SUBJECT', 'issuer')
    monkeypatch.delenv('ACL_NIGHTLY_RUN_CONFIG', raising=False)
    monkeypatch.setattr(browser, 'time', SimpleNamespace(time=lambda: 100))
    monkeypatch.setattr(browser.settings, 'keycloak_issuer', ISSUER)
    claims = dict(iss=ISSUER, sub='member', azp='s3rch-web', aud=['account', 's3rch-web'],
                  typ='Bearer', amr=['mfa'], scope='openid acl:contacts:read acl:contacts:write',
                  principal=OWNER, currentKey=KEY, exp=120)
    app = FastAPI()
    app.include_router(router, prefix='/api/v1')
    nightly.install(app)
    monkeypatch.setattr(deps, 'validate_access_token', AsyncMock(return_value=claims))
    app.state.rate_limiter = SimpleNamespace(allow=lambda *_: True)
    app.state.contact_slots = asyncio.Semaphore(2)
    app.state.credential_slots = asyncio.Semaphore(0)
    app.state.browser_slots = asyncio.Semaphore(2)
    app.state.browser_limiter = Mock()
    app.state.browser_limiter.allow.return_value = True
    source = Mock(spec=browser.IssuerCredentials)
    source.policy_at = Mock(return_value={'trust': {}})
    credential = dict(kind='oidc', iss=ISSUER, tenant=str(TENANT), sub='member')
    projection = dict(principal=OWNER, currentKey=KEY, credential=credential,
                      tenant=str(TENANT), source='domain')
    source.read_bound.return_value = projection, DIGEST, {'trust': {}}
    app.state.credential_bindings = {(TENANT, 'issuer'): SimpleNamespace(source=source)}
    monkeypatch.setitem(sys.modules, 'statement_source', SimpleNamespace(encoded=lambda _: b'fence'))
    monkeypatch.setattr(browser_contacts, '_accounts', lambda _: ({}, {}))
    verify = Mock(return_value={'currentKey': KEY})
    monkeypatch.setattr(browser_contacts.PlaneContacts, '_verify', verify)
    def journal(op, context, **values):
        assert context == dict(tenant=str(TENANT), source='domain', evaluatedAt=100)
        assert values['principal'] == OWNER
        if op == 'contacts/commit':
            assert values['authorityDigest'] == DIGEST and values['expectedRevision'] == 0
        return dict(authorityDigest=DIGEST, revision=int('document' in values),
                    checkpoint=None, nonce=None, document=None)
    post = Mock(side_effect=journal)
    monkeypatch.setattr(plane_journal, 'request', post)
    async def call(route='read', headers=HEADERS, **fields):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://acl') as client:
            data = dict(evaluatedAt=100, kind='descriptor', owner=OWNER)
            return await client.post(PATH + route, headers=headers, json={**data, **fields})
    return SimpleNamespace(app=app, source=source, post=post, call=call, claims=claims,
                           credential=credential, verify=verify)


@pytest.mark.asyncio
async def test_browser_contact_read_and_signed_write(web):
    result = await web.call()
    assert result.status_code == 200, result.text
    assert result.json()['revision'] == 0
    assert web.source.read_bound.call_args.args[0] == web.credential
    assert web.post.call_count == 2
    response = await web.call('write', signature='sig', revision=0, payload='e30=', fence=result.json()['fence'])
    assert response.status_code == 200 and response.json()['revision'] == 1
    assert web.verify.call_args.kwargs['signature'] == 'sig'
    assert web.post.call_args.kwargs['document'] == 'e30='


@pytest.mark.asyncio
@pytest.mark.parametrize('change', [
    dict(tenant_id='foreign'), dict(scope='openid'), dict(scope='acl:contacts:read acl:identity:credential-source'),
    dict(principal=KEY), dict(currentKey=OWNER), dict(iss='foreign'), dict(aud='account'), dict(exp=100),
])
async def test_browser_refuses_wrong_claims(web, change):
    web.claims.update(change)
    assert (await web.call()).status_code == 403
    web.post.assert_not_called()


@pytest.mark.asyncio
async def test_browser_no_foreign_tenant_or_owner_or_revoked_authority(web):
    assert (await web.call(headers={**HEADERS, 'X-Tenant-ID': 'foreign'})).status_code == 403
    assert (await web.call(owner=KEY, kind='vault')).status_code == 403
    web.source.read_bound.side_effect = AdmissionRejected('revoked')
    assert (await web.call()).status_code == 403
    web.app.state.credential_bindings = None
    assert (await web.call()).status_code == 503
    web.post.assert_not_called()


@pytest.mark.asyncio
async def test_contact_confirm_refuses_stale_read(web):
    web.post.side_effect = [dict(authorityDigest=DIGEST, revision=0, checkpoint=None, nonce=None, document=None),
                            HistoryConflict('stale')]
    assert (await web.call()).status_code == 409


def test_journal_checks_selector_and_never_retries_conflicts(monkeypatch):
    context = dict(tenant=str(TENANT), source='domain', evaluatedAt=100)
    monkeypatch.setenv('PLANE_ACL_JOURNAL_TOKEN', 'unit')
    monkeypatch.setenv('HYPERMESH_PLANE_URL', 'http://plane:8000')
    monkeypatch.setenv('PLANE_ACL_JOURNAL_ORIGIN', 'https://plane.example')
    reply = dict(context, version=1, authorityDigest=DIGEST, scope='forum')
    send = Mock(side_effect=[httpx.Response(200, json=reply),
                             httpx.Response(200, json=dict(reply, scope='foreign')), httpx.Response(409)])
    client = httpx.Client
    monkeypatch.setattr(httpx, 'Client', lambda **kw: client(transport=httpx.MockTransport(send), **kw))
    assert plane_journal.request('statements/read', context, scope='forum') == reply
    with pytest.raises(RuntimeError):
        plane_journal.request('statements/read', context, scope='forum')
    with pytest.raises(HistoryConflict):
        plane_journal.request('statements/commit', context, scope='forum')
    assert send.call_count == 3

    assert send.call_args.args[0].url.host == 'plane.example'


@pytest.mark.parametrize('origin', ['', 'http://plane:8000', 'https://plane.example/other'])
def test_invalid_private_origin_never_falls_back(monkeypatch, origin):
    monkeypatch.setenv('HYPERMESH_PLANE_URL', 'https://plane.example')
    monkeypatch.setenv('PLANE_ACL_JOURNAL_ORIGIN', origin)
    monkeypatch.setenv('PLANE_ACL_JOURNAL_TOKEN', 'unit')
    client = Mock()
    monkeypatch.setattr(httpx, 'Client', client)
    with pytest.raises(RuntimeError):
        plane_journal.request('media/catalog', dict(tenant=str(TENANT), source='domain', evaluatedAt=100))
    client.assert_not_called()


@pytest.mark.asyncio
async def test_over_quota_browser_never_uses_issuer_or_plane(web):
    state = web.app.state
    state.browser_limiter.allow.return_value = False
    assert (await web.call()).status_code == 429
    state.browser_limiter.allow.assert_called_once_with(TENANT, 'member')
    web.source.read_bound.assert_not_called()
    web.post.assert_not_called()
    state.browser_limiter.allow.return_value = True
    state.browser_slots = asyncio.Semaphore(0)
    assert (await web.call()).status_code == 429
    web.source.read_bound.assert_not_called()


@pytest.mark.parametrize('case', ['boundary', 'changed', 'same-second', 'twice'])
def test_squad_credential_boundary_rechecks_bearer(web, monkeypatch, case):
    clock = Mock(return_value=100)
    monkeypatch.setattr(browser.time, 'time', clock)
    read = web.source.read_bound
    def evaluate(credential, at, cancel):
        if read.call_count == 1 or case == 'twice':
            if case != 'same-second':
                clock.return_value += 1
            raise HistoryConflict('credential request expired')
        projection, digest, policy = read.return_value
        if case == 'changed':
            projection = dict(projection, currentKey=OWNER)
        return projection, digest, policy
    read.side_effect = evaluate
    args = web.source, web.claims, TENANT, frozenset()
    if case == 'boundary':
        actor = browser._bind_squad(*args)
        assert actor.started_at == 100 and actor.current_key == KEY
    else:
        with pytest.raises(AdmissionRejected if case == 'changed' else HistoryConflict):
            browser._bind_squad(*args)
    assert read.call_count == (1 if case == 'same-second' else 2)
