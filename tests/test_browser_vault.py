"""Signed browser contract against an in-memory Storage HTTP boundary."""
import asyncio
import base64
import json
from hashlib import sha256
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from acl_service.domain import browser_vault
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure import plane_journal
from acl_service.interfaces.api.vault_routes import router
from test_browser_acl import DIGEST, HEADERS, OWNER, TENANT, web

JOURNAL_REQUEST = plane_journal.request
ORIGIN = 'https://s3r.ch'
VAULT = 'a' * 64
DATA = b'opaque'
OBJECT = sha256(DATA).hexdigest()
REVISION = 'f' * 64
STORAGE = 'https://storage.example/api/v1/storage/records/vault/'


def _sign(private, action, expected=None, **changes):
    write = action in ('write', 'putObject')
    op = dict(origin=ORIGIN, owner=OWNER, vaultId=VAULT, action=action,
              id=OBJECT if action.endswith('Object') else VAULT, digest=OBJECT if write else None,
              expected=expected, issuedAt=99, expiresAt=159)
    op.update(changes)
    transcript = json.dumps(['s3rch-vault-operation-v1', *op.values()], separators=(',', ':'))
    r, s = utils.decode_dss_signature(private.sign(transcript.encode(), ec.ECDSA(hashes.SHA384())))
    compact = r.to_bytes(48, 'big') + min(s, private.curve.group_order - s).to_bytes(48, 'big')
    return dict(op={'v': 1, **op}, sig=base64.urlsafe_b64encode(compact).decode(),
                bytes=base64.b64encode(DATA).decode() if write else None)


@pytest.fixture
def vault(web, monkeypatch):
    monkeypatch.setenv('S3RCH_ACL_VAULT_POLICY', json.dumps(dict(
        tenant=str(TENANT), origin=ORIGIN, owners={VAULT: OWNER})))
    monkeypatch.setenv('S3RCH_ACL_VAULT_STORAGE_API_KEY', 'service-key')
    monkeypatch.setenv('S3RCH_ACL_VAULT_STORAGE_ORIGIN', 'https://storage.example')
    monkeypatch.setattr(browser_vault, 'time', SimpleNamespace(time=lambda: 100))
    web.app.include_router(router, prefix='/api/v1')
    web.app.state.vault_uploads = set()
    web.app.state.vault_slots = asyncio.Semaphore(2)
    private = ec.generate_private_key(ec.SECP384R1())
    point = private.public_key().public_numbers()
    current = '.'.join(base64.urlsafe_b64encode(n.to_bytes(48, 'big')).decode() for n in (point.x, point.y))
    web.claims.update(scope='acl:vault:read acl:vault:write', currentKey=current)
    web.source.read_bound.return_value[0]['currentKey'] = current
    web.source.policy_at.return_value = {'trust': {}, 'until': 140}
    web.source.read_bound.return_value[2]['until'] = 140
    calls, responses = [], []
    plane = SimpleNamespace(pointers={}, requests=[], conflict=False, override={})

    def journal(route, body):
        plane.requests.append((route, body))
        selector = dict(tenant=str(TENANT), source='domain', evaluatedAt=100, principal=OWNER,
                        vaultId=VAULT, objectId=body['objectId'], authorityDigest=DIGEST)
        key = body['objectId']
        revision, digest = plane.pointers.get(key, (None, None))
        if route == 'vault/commit':
            assert body == dict(selector, expectedRevision=body['expectedRevision'], digest=OBJECT, expiresAt=120)
            if plane.conflict or (key is None and body['expectedRevision'] != revision):
                raise HistoryConflict()
            if not key or revision is None:
                revision, digest = (REVISION if revision is None else 'e' * 64), body['digest']
                plane.pointers[key] = revision, digest
        else:
            assert route == 'vault/read' and body == selector
        return dict(selector, version=1, revision=revision, digest=digest) | plane.override

    monkeypatch.setattr(plane_journal, 'request', JOURNAL_REQUEST)
    monkeypatch.setattr(plane_journal, '_post', journal)

    def storage(request):
        assert request.headers['x-api-key'] == 'service-key'
        assert 'authorization' not in request.headers and 'cookie' not in request.headers
        assert request.headers['x-tenant-id'] == str(TENANT)
        calls.append(request)
        status, data = responses.pop(0)
        return httpx.Response(status, headers={'ETag': '"' + '0' * 64 + '"'}, content=data)

    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, 'AsyncClient',
                        lambda **kw: client(transport=httpx.MockTransport(storage), **kw))

    async def call(body, origin=ORIGIN, stream=None, **headers):
        async with client(transport=httpx.ASGITransport(app=web.app), base_url='https://acl') as session:
            payload = {'json': body}
            if stream:
                payload = {'content': stream}
                headers['Content-Type'] = 'application/json'
            return await session.post('/api/v1/acl/sociacl/vault', **payload,
                                      headers={**HEADERS, 'Origin': origin, **headers})

    return SimpleNamespace(plane=plane, calls=calls, responses=responses, call=call, web=web,
                           sign=lambda *a, **kw: _sign(private, *a, **kw))


async def test_conditional_head_create_replace_conflict_and_read(vault):
    assert (await vault.call(vault.sign('read'))).json() is None
    assert not vault.calls
    vault.responses.extend([(201, b''), (412, b''), (200, DATA), (200, DATA)])
    for expected, revision in ((None, REVISION), (REVISION, 'e' * 64)):
        result = await vault.call(vault.sign('write', expected))
        assert result.status_code == 200 and result.json() == {'revision': revision}
        assert vault.plane.requests[-1][1]['expectedRevision'] == expected
    assert (await vault.call(vault.sign('write', REVISION))).status_code == 409
    assert len(vault.calls) == 3
    result = await vault.call(vault.sign('read'))
    assert result.json() == {'bytes': base64.b64encode(DATA).decode(), 'revision': 'e' * 64}
    assert result.headers['cache-control'] == 'private, no-store'
    key = sha256(f's3rch-vault-candidate-v1\0{VAULT}\0head\0{OBJECT}'.encode()).hexdigest()
    assert all(str(req.url) == STORAGE + key for req in vault.calls)
    for req in vault.calls[:2]:
        assert req.method == 'PUT' and req.content == DATA
        assert req.headers['if-none-match'] == '*' and 'if-match' not in req.headers


@pytest.mark.parametrize('action', ['write', 'putObject'])
async def test_authority_conflict_after_upload_cannot_publish(vault, action):
    vault.responses.append((201, b''))
    vault.plane.conflict = True
    assert (await vault.call(vault.sign(action))).status_code == 409
    assert vault.plane.requests[-1][0] == 'vault/commit'
    assert not vault.plane.pointers
    read = 'read' if action == 'write' else 'getObject'
    assert (await vault.call(vault.sign(read))).json() is None
    assert [req.method for req in vault.calls] == ['PUT']


async def test_failed_replacement_leaves_existing_head_visible(vault):
    old = b'previous ciphertext'
    vault.plane.pointers[None] = REVISION, sha256(old).hexdigest()
    vault.responses.extend([(201, b''), (200, old)])
    vault.plane.conflict = True
    assert (await vault.call(vault.sign('write', REVISION))).status_code == 409
    assert (await vault.call(vault.sign('read'))).json() == {
        'revision': REVISION, 'bytes': base64.b64encode(old).decode()}
    assert vault.calls[0].url != vault.calls[1].url


@pytest.mark.parametrize('change', [dict(authorityDigest='e' * 64), dict(objectId=OBJECT),
                                    dict(digest=OBJECT), dict(principal='foreign')])
async def test_refuse_inconsistent_plane_reply(vault, change):
    vault.plane.override = change
    assert (await vault.call(vault.sign('read'))).status_code == 503
    assert not vault.calls


async def test_immutable_address_and_digest_checked_replay(vault):
    vault.responses.extend([(201, b''), (412, b''), (200, DATA), (200, DATA), (200, b'corrupt')])
    for _ in range(2):
        assert (await vault.call(vault.sign('putObject'))).json() == {'ok': True}
    assert (await vault.call(vault.sign('getObject'))).json() == {'bytes': base64.b64encode(DATA).decode()}
    assert (await vault.call(vault.sign('getObject'))).status_code == 503
    key = sha256(f's3rch-vault-candidate-v1\0{VAULT}\0{OBJECT}\0{OBJECT}'.encode()).hexdigest()
    assert all(str(req.url) == STORAGE + key for req in vault.calls)
    assert [req.method for req in vault.calls] == ['PUT', 'PUT', 'GET', 'GET', 'GET']


async def test_no_storage_on_invalid_signed_requests(vault):
    for change in (dict(owner='other'), dict(origin='https://foreign.example'), dict(expiresAt=100),
                   dict(issuedAt=101), dict(id=OBJECT), dict(expected=REVISION),
                   dict(vaultId=REVISION, id=REVISION), dict(expiresAt=160)):
        assert (await vault.call(vault.sign('read', **change))).status_code in (400, 403)
    for change in (dict(sig='a' * 128), dict(extra=True), dict(bytes='eA=='), dict(bytes=None), dict(bytes=[0] * 10)):
        assert (await vault.call({**vault.sign('write'), **change})).status_code in (400, 403)
    assert (await vault.call(vault.sign('read'), origin='https://foreign.example')).status_code == 403
    assert (await vault.call(vault.sign('read'), **{'X-Tenant-ID': 'foreign'})).status_code == 403
    for action in ('read', 'getObject', 'write', 'putObject'):
        vault.web.claims['scope'] = 'acl:vault:' + ('read' if action in ('write', 'putObject') else 'write')
        assert (await vault.call(vault.sign(action))).status_code == 403
    assert not vault.calls


@pytest.mark.parametrize('before', [True, False])
async def test_revocation_before_storage_or_before_release(vault, before):
    vault.plane.pointers[None] = REVISION, OBJECT
    source = vault.web.source
    source.read_bound.side_effect = [source.read_bound.return_value] * (1 if before else 3) + [AdmissionRejected()]
    vault.responses.append((200, DATA))
    result = await vault.call(vault.sign('write' if before else 'read'))
    assert result.status_code == 403 and len(vault.calls) == (0 if before else 1)


async def test_revocation_after_staging_skips_publication(vault):
    source = vault.web.source
    source.read_bound.side_effect = [source.read_bound.return_value] * 3 + [AdmissionRejected()]
    vault.responses.append((201, b''))
    assert (await vault.call(vault.sign('write'))).status_code == 403
    assert [req.method for req in vault.calls] == ['PUT']
    assert [route for route, _ in vault.plane.requests] == ['vault/read']


@pytest.mark.parametrize('status,data', [(404, b''), (200, b'other')])
async def test_unverifiable_collision_never_commits(vault, status, data):
    vault.responses.extend([(412, b''), (status, data)])
    assert (await vault.call(vault.sign('write'))).status_code == 503
    assert not vault.plane.pointers
    assert [route for route, _ in vault.plane.requests] == ['vault/read']


async def test_missing_published_ciphertext_is_not_an_empty_vault(vault):
    vault.plane.pointers[None] = REVISION, OBJECT
    vault.responses.append((404, b''))
    assert (await vault.call(vault.sign('read'))).status_code == 503


async def test_slow_owner_upload_does_not_reserve_backend(vault):
    started, finish = asyncio.Event(), asyncio.Event()
    state = vault.web.app.state

    async def slow_upload():
        started.set()
        await finish.wait()
        yield json.dumps(vault.sign('read')).encode()

    task = asyncio.create_task(vault.call(None, stream=slow_upload()))
    try:
        await asyncio.wait_for(started.wait(), timeout=3)
        assert state.vault_uploads == {OWNER}
        assert (await vault.call(vault.sign('read'))).status_code == 429
        async with state.vault_slots:
            assert not state.vault_slots.locked()
        assert not vault.plane.requests
    finally:
        finish.set()
    assert (await task).status_code == 200
    assert not state.vault_uploads


async def test_unconfigured_owner_rejected_before_reading_body(vault, monkeypatch):
    monkeypatch.setenv('S3RCH_ACL_VAULT_POLICY', json.dumps(dict(
        tenant=str(TENANT), origin=ORIGIN, owners={VAULT: vault.web.claims['currentKey']})))

    consumed = asyncio.Event()

    async def unexpected():
        consumed.set()
        yield b''

    assert (await vault.call(None, stream=unexpected())).status_code == 403
    assert not consumed.is_set() and not vault.web.app.state.vault_uploads
