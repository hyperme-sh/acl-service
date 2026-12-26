"""Contract checks for the claims-only Plane binding."""
import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock
import httpx
import pytest

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure import issuer_credentials as issuer

OWNER = 'a' * 64 + '.' + 'b' * 64
CURRENT = 'c' * 64 + '.' + 'd' * 64
CREDENTIAL = {'kind': 'oidc', 'iss': 'https://issuer.example', 'tenant': 'network', 'sub': 'user'}
SCOPE = dict(tenant='tenant', source='source', evaluatedAt=123)


@pytest.fixture
def domain(monkeypatch):
    monkeypatch.setenv('HYPERMESH_PLANE_URL', 'https://plane.example')
    monkeypatch.setenv('PLANE_ACL_CREDENTIAL_TOKEN', 'unit')
    monkeypatch.setitem(sys.modules, 'history_admission', SimpleNamespace(FORK_PREFIX=b'fork'))
    monkeypatch.setattr(issuer, 'time', SimpleNamespace(time=lambda: 123))
    verifier = Mock(return_value=dict(heads={OWNER: 1}, principal=OWNER, currentKey=CURRENT))
    monkeypatch.setattr(issuer, '_resolve', verifier)
    state = SimpleNamespace(rows=[dict(principal=OWNER, genesis='e30=', entries=[], headFloor=0)],
                            status=200, calls=[], verifier=verifier, echo=SCOPE)

    def send(req):
        assert req.headers['authorization'] == 'Bearer unit'
        assert req.url.host == 'plane.example'
        state.calls.append(req.url.path)
        result = dict(version=1, **state.echo, authorityDigest='a' * 64)
        if req.url.path.endswith('/read'):
            assert json.loads(req.content) == SCOPE
            return httpx.Response(200, json=dict(result, accounts=state.rows))
        assert req.url.path.endswith('/observe')
        assert json.loads(req.content) == dict(SCOPE, authorityDigest='a' * 64, heads={OWNER: 1})
        return httpx.Response(state.status, json=result)

    client = httpx.Client
    monkeypatch.setattr(httpx, 'Client', lambda **kw: client(transport=httpx.MockTransport(send), **kw))
    source = issuer.IssuerCredentials('tenant', 'source', lambda _: {'trust': {}})
    state.read = lambda: source.read(CREDENTIAL, 123, lambda: None)
    with source.store:
        yield state


def test_current_key_and_scope_only_after_observation(domain):
    assert domain.read() == dict(SCOPE, version=1, credential=CREDENTIAL, principal=OWNER, currentKey=CURRENT)
    assert len(domain.calls) == 2
    assert domain.verifier.call_args.args[0][OWNER].genesis == b'{}'


@pytest.mark.parametrize('code,error', [(409, HistoryConflict), (503, RuntimeError), (302, RuntimeError)])
def test_no_claims_without_commit(domain, code, error):
    domain.status = code
    with pytest.raises(error):
        domain.read()
    assert len(domain.calls) == 2


@pytest.mark.parametrize('fault', ['foreign', 'duplicate', 'floor', 'unknown', 'missing', 'expired'])
def test_invalid_domains_do_not_observe(domain, fault, monkeypatch):
    if fault == 'foreign':
        domain.echo = dict(SCOPE, tenant='other')
    if fault == 'duplicate':
        domain.rows *= 2
    if fault == 'floor':
        domain.rows[0]['headFloor'] = 2
    if fault == 'unknown':
        domain.verifier.return_value['principal'] = CURRENT
    if fault == 'missing':
        domain.verifier.return_value['heads'] = {}
    if fault == 'expired':
        monkeypatch.setattr(issuer.time, 'time', Mock(side_effect=[123, 123, 124]))
    with pytest.raises((AdmissionRejected, HistoryConflict)):
        domain.read()
    assert len(domain.calls) == 1


def test_private_issuer_origin_is_independent_of_other_plane_calls(monkeypatch):
    monkeypatch.setenv('HYPERMESH_PLANE_URL', 'http://plane:8000')
    monkeypatch.setenv('PLANE_ACL_CREDENTIAL_ORIGIN', 'https://api.test.hyperme.sh:8444')
    monkeypatch.setenv('PLANE_ACL_CREDENTIAL_TOKEN', 'unit')
    source = issuer.IssuerCredentials('tenant', 'source', lambda _: {})
    with source.store:
        assert str(source.store.base_url) == (
            'https://api.test.hyperme.sh:8444/api/v1/hypermesh/internal/acl/credential-source/')
    assert issuer.os.environ['HYPERMESH_PLANE_URL'] == 'http://plane:8000'


@pytest.mark.parametrize('origin', ['', 'http://plane:8000', 'https://plane.example/other'])
def test_invalid_private_origin_does_not_fall_back(monkeypatch, origin):
    monkeypatch.setenv('HYPERMESH_PLANE_URL', 'https://plane.example')
    monkeypatch.setenv('PLANE_ACL_CREDENTIAL_ORIGIN', origin)
    monkeypatch.setenv('PLANE_ACL_CREDENTIAL_TOKEN', 'unit')
    with pytest.raises(AdmissionRejected):
        issuer.IssuerCredentials('tenant', 'source', lambda _: {})
