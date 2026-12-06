"""Startup/storage contracts; execute in CI only."""
import base64
import json
import sqlite3
import sys
import time
from contextlib import closing
from types import SimpleNamespace
from uuid import UUID
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from acl_service.domain.keyring_store import StoreRejected
from acl_service.infrastructure.statement_bindings import CONFIG_NAME, load_statement_bindings
from acl_service.infrastructure.witness_signer import WitnessKey

TENANT = 'a5ed86d0-cb50-4404-a5ac-410aab086a82'


@pytest.fixture
def configured(tmp_path):
    history = tmp_path / 'history.db'; freshness = tmp_path / 'freshness.db'
    with closing(sqlite3.connect(history)) as db, db:
        db.execute('CREATE TABLE statement_tenant (id INTEGER, tenant TEXT)')
        db.execute('INSERT INTO statement_tenant VALUES (1, ?)', (TENANT,))
        db.execute('CREATE TABLE statement_scopes (scope TEXT)')
        db.execute("INSERT INTO statement_scopes VALUES ('forum')")
    with closing(sqlite3.connect(freshness)) as db, db:
        db.execute('CREATE TABLE authority_checkpoint (id INTEGER, digest BLOB)')
        db.execute("INSERT INTO authority_checkpoint VALUES (1, x'01')")
        db.execute('CREATE TABLE statement_checkpoints (scope TEXT, digest BLOB)')
        db.execute("INSERT INTO statement_checkpoints VALUES ('forum', x'01')")
    rows = [dict(tenant=TENANT, subject=subject, scope='forum', historyFile=str(history), freshnessFile=str(freshness))
            for subject in ('service-one', 'service-two')]
    config = tmp_path / 'bindings.json'; config.write_text(json.dumps({'version': 1, 'bindings': rows}))
    for path in (config, history, freshness): path.chmod(0o600)
    return config, history, freshness, rows


def test_loads_only_exact_bindings_and_reuses_source(configured):
    config, _, _, _ = configured
    calls = []
    def factory(binding):
        calls.append(binding)
        return SimpleNamespace(tenant=TENANT, production_ready=True)
    bindings = load_statement_bindings({CONFIG_NAME: str(config)}, source_factory=factory)
    assert set(bindings) == {(UUID(TENANT), subject, 'forum') for subject in ('service-one', 'service-two')}
    assert len(calls) == 1
    assert all(binding.owner_chain_floors is None for binding in bindings.values())
    assert bindings[(UUID(TENANT), 'service-one', 'forum')].source is bindings[(UUID(TENANT), 'service-two', 'forum')].source


@pytest.mark.parametrize('mutation', ['tenant', 'scope', 'authority', 'checkpoint', 'missing', 'public', 'alias'])
def test_unprovisioned_or_unsafe_store_cannot_construct_source(configured, mutation):
    config, history, freshness, _ = configured
    if mutation in ('tenant', 'scope'):
        with closing(sqlite3.connect(history)) as db, db:
            db.execute('DELETE FROM ' + ('statement_tenant' if mutation == 'tenant' else 'statement_scopes'))
    elif mutation in ('authority', 'checkpoint'):
        with closing(sqlite3.connect(freshness)) as db, db:
            db.execute('DELETE FROM ' + ('authority_checkpoint' if mutation == 'authority' else 'statement_checkpoints'))
    elif mutation == 'missing': history.unlink()
    elif mutation == 'public': history.chmod(0o644)
    else:
        freshness.unlink(); freshness.hardlink_to(history)
    calls = []
    with pytest.raises(RuntimeError, match='^Invalid statement source binding configuration$'):
        load_statement_bindings({CONFIG_NAME: str(config)}, source_factory=lambda binding: calls.append(binding))
    assert not calls
    if mutation == 'missing': assert not history.exists()


@pytest.mark.parametrize('source', [SimpleNamespace(tenant=TENANT, production_ready=False),
                                   SimpleNamespace(tenant='other', production_ready=True)])
def test_rejects_unprotected_or_cross_tenant_source(configured, source):
    config, _, _, _ = configured
    with pytest.raises(RuntimeError):
        load_statement_bindings({CONFIG_NAME: str(config)}, source_factory=lambda binding: source)


def test_application_factory_uses_configured_bindings(monkeypatch):
    from acl_service.app import create_app
    from acl_service.interfaces.api.statement_routes import StatementBinding
    principal = (UUID(TENANT), 'service', 'forum')
    delegation = object()
    configured = {principal: StatementBinding('forum', object(), delegation_source=delegation),
                  (UUID(TENANT), 'other', 'forum'): StatementBinding('forum', object())}
    monkeypatch.setattr('acl_service.infrastructure.statement_bindings.load_statement_bindings', lambda: configured)
    monkeypatch.delenv('SOCIACL_DELEGATION_BINDINGS_FILE', raising=False)
    app = create_app()
    assert dict(app.state.statement_bindings) == configured
    assert set(app.state.delegation_bindings) == {principal}
    assert app.state.delegation_bindings[principal].source is delegation
    assert dict(create_app(statement_bindings={}).state.statement_bindings) == {}


def test_postgres_binding_uses_its_protected_source_for_owner_chain_floors(configured):
    config, _, _, _ = configured
    config.write_text(json.dumps({'version': 1, 'bindings': [
        dict(tenant=TENANT, subject='service', scope='forum', postgresFile=str(config.parent / 'postgres.json'),
             rotationMode='owner-chain'),
    ]}))
    scope_checks = []
    store = object()
    source = SimpleNamespace(tenant=TENANT, production_ready=True, store=store,
                             check_scope=lambda scope, **kwargs: scope_checks.append((scope, kwargs)))
    bindings = load_statement_bindings({CONFIG_NAME: str(config)}, source_factory=lambda _: source)
    binding = bindings[(UUID(TENANT), 'service', 'forum')]
    assert scope_checks == [('forum', {'forum': None, 'rotation_mode': 'owner-chain'})]
    assert binding.owner_chain_floors.store is store
    assert binding.owner_chain_snapshot is True


def test_plane_publication_reuses_the_owner_chain_binding(configured, monkeypatch):
    config, _, _, _ = configured
    config.write_text(json.dumps({'version': 1, 'bindings': [
        dict(tenant=TENANT, subject='s3rch', scope='forum', postgresFile=str(config.parent / 'postgres.json'),
             rotationMode='owner-chain', delegationAudience='https://test.s3r.ch',
             planePublicationOrigin='https://plane.example.test'),
    ]}))
    journal, decide = object(), object()
    monkeypatch.setattr('acl_service.infrastructure.statement_bindings._load_verifiers', lambda *_: None)
    monkeypatch.setitem(sys.modules, 'delegation_source',
                        SimpleNamespace(DelegationSource=lambda *_args, **_kwargs: journal))
    calls = []

    def publication(origin, tenant):
        calls.append((origin, tenant))
        return decide

    monkeypatch.setattr('acl_service.infrastructure.forum_commit.plane_forum_publication', publication)
    source = SimpleNamespace(tenant=TENANT, production_ready=True, store=object(), check_scope=lambda *_a, **_k: None)
    bindings = load_statement_bindings({CONFIG_NAME: str(config)}, source_factory=lambda _: source)
    binding = bindings[(UUID(TENANT), 's3rch', 'forum')]
    assert binding.source is source and binding.delegation_source is journal
    assert binding.forum_publication is decide and calls == [('https://plane.example.test', UUID(TENANT))]


def test_signup_binding_signs_only_with_its_pinned_test_witness(configured, monkeypatch):
    config, _, _, _ = configured
    pem_path = config.parent / 'test-witness.pem'
    private = ec.generate_private_key(ec.SECP256R1())
    pem_path.write_bytes(private.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    pem_path.chmod(0o600)
    config.write_text(json.dumps({'version': 1, 'bindings': [
        dict(tenant=TENANT, subject='s3rch-test', scope='forum', postgresFile=str(config.parent / 'postgres.json'),
             rotationMode='owner-chain', delegationAudience='https://test.s3r.ch',
             testSignup={'kid': 'test-genesis', 'signingKeyFile': str(pem_path)}),
    ]}))
    monkeypatch.setattr('acl_service.infrastructure.statement_bindings._load_verifiers', lambda *_: None)
    monkeypatch.setitem(sys.modules, 'delegation_source',
                        SimpleNamespace(DelegationSource=lambda *_args, **_kwargs: object()))
    source = SimpleNamespace(tenant=TENANT, production_ready=True, store=SimpleNamespace(close=lambda: None),
                             check_scope=lambda *_a, **_k: None)
    bindings = load_statement_bindings({CONFIG_NAME: str(config)}, source_factory=lambda _: source)
    binding = bindings[(UUID(TENANT), 's3rch-test', 'forum')]
    now = int(time.time())
    key = WitnessKey('test-genesis', now - 10, now + 60, private.public_key()).jwk()
    sign = binding.test_signup
    token = sign({'jwks': {'keys': [key]}}, 'principal', 'epub', now)
    header, payload, signature = token.split('.')
    claims = json.loads(base64.urlsafe_b64decode(payload + '==='))
    assert claims['typ'] == 'sociacl-genesis-epub-attest-v1' and claims['iat'] == now
    assert claims['principal'] == 'principal' and claims['epub'] == 'epub'
    raw = base64.urlsafe_b64decode(signature + '==')
    der = utils.encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))
    private.public_key().verify(der, (header + '.' + payload).encode('ascii'), ec.ECDSA(hashes.SHA256()))
    for keys in ([], [key, key], [key | {'x': 'wrong-key'}], [key | {'notAfter': now - 1}]):
        with pytest.raises(StoreRejected):
            sign({'jwks': {'keys': keys}}, 'principal', 'epub', now)

    for invalid in (b'a' * 8193, ec.generate_private_key(ec.SECP384R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())):
        pem_path.write_bytes(invalid)
        with pytest.raises(RuntimeError, match='^Invalid statement source binding configuration$'):
            load_statement_bindings({CONFIG_NAME: str(config)}, source_factory=lambda _: source)
