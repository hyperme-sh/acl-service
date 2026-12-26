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
from acl_service.domain.history_store import AdmissionRejected
from acl_service.interfaces.api.vault_routes import router
from test_browser_acl import HEADERS, OWNER, TENANT, web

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
    web.app.state.vault_slots = asyncio.Semaphore(2)
    private = ec.generate_private_key(ec.SECP384R1())
    point = private.public_key().public_numbers()
    current = '.'.join(base64.urlsafe_b64encode(n.to_bytes(48, 'big')).decode() for n in (point.x, point.y))
    web.claims.update(scope='acl:vault:read acl:vault:write', currentKey=current)
    web.source.read_bound.return_value[0]['currentKey'] = current
    calls, responses = [], []

    def storage(request):
        assert request.headers['x-api-key'] == 'service-key'
        assert 'authorization' not in request.headers and 'cookie' not in request.headers
        assert request.headers['x-tenant-id'] == str(TENANT)
        calls.append(request)
        status, data = responses.pop(0)
        return httpx.Response(status, headers={'ETag': f'"{REVISION}"'}, content=data)

    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, 'AsyncClient',
                        lambda **kw: client(transport=httpx.MockTransport(storage), **kw))

    async def call(body, origin=ORIGIN, **headers):
        async with client(transport=httpx.ASGITransport(app=web.app), base_url='https://acl') as session:
            return await session.post('/api/v1/acl/sociacl/vault', json=body,
                                      headers={**HEADERS, 'Origin': origin, **headers})

    return SimpleNamespace(calls=calls, responses=responses, call=call, web=web,
                           sign=lambda *a, **kw: _sign(private, *a, **kw))


async def test_conditional_head_create_replace_conflict_and_read(vault):
    vault.responses.extend([(201, b''), (204, b''), (412, b''), (200, DATA), (404, b'')])
    for expected in (None, REVISION):
        result = await vault.call(vault.sign('write', expected))
        assert result.status_code == 200 and result.json() == {'revision': REVISION}
        request = vault.calls[-1]
        assert str(request.url) == STORAGE + VAULT and request.method == 'PUT' and request.content == DATA
        if expected:
            assert request.headers['if-match'] == f'"{REVISION}"'
        else:
            assert request.headers['if-none-match'] == '*'
    assert (await vault.call(vault.sign('write', REVISION))).status_code == 409
    result = await vault.call(vault.sign('read'))
    assert result.json() == {'bytes': base64.b64encode(DATA).decode(), 'revision': REVISION}
    assert result.headers['cache-control'] == 'private, no-store'
    assert (await vault.call(vault.sign('read'))).json() is None


async def test_immutable_address_and_digest_checked_replay(vault):
    vault.responses.extend([(201, b''), (412, b''), (200, DATA), (200, DATA), (200, b'corrupt')])
    for _ in range(2):
        assert (await vault.call(vault.sign('putObject'))).json() == {'ok': True}
    assert (await vault.call(vault.sign('getObject'))).json() == {'bytes': base64.b64encode(DATA).decode()}
    assert (await vault.call(vault.sign('getObject'))).status_code == 503
    key = sha256(f's3rch-vault-object-v1\0{VAULT}\0{OBJECT}'.encode()).hexdigest()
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
    source = vault.web.source
    source.read_bound.side_effect = [source.read_bound.return_value] * (1 if before else 2) + [AdmissionRejected()]
    vault.responses.append((200, DATA))
    result = await vault.call(vault.sign('write' if before else 'read'))
    assert result.status_code == 403 and len(vault.calls) == (0 if before else 1)
