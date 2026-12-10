"""Native signed recovery contracts on a CI-owned PostgreSQL source.

Authentication is substituted at the ASGI dependency; native signatures,
protected policy parsing, storage, checkpoints and restart reads are real.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import asyncio
import json
from pathlib import Path
import subprocess
from threading import Barrier
from types import SimpleNamespace
from uuid import UUID, uuid4

import httpx
import pytest
from asgi_lifespan import LifespanManager
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ProgrammingError
from fastapi import FastAPI

from acl_service import deps
from acl_service.app import create_app
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.domain.keyring_store import StoreRejected
from acl_service.infrastructure.forum_owner_chain_floor import (
    OwnerChainFloor, PostgresForumOwnerChainFloors, initialize_statement_owner_chain_floors,
)
from acl_service.infrastructure.postgres_history_store import PostgresHistoryStore
from acl_service.infrastructure.postgres_media_provision import (
    install_statement_owner_chain_floors, provision_empty_media_source, provision_empty_statement_source,
)
from acl_service.infrastructure.signed_store_bindings import load_signed_store_bindings
from api.core import config as api_config
from auth_service.schemas import AuthMeResponse
from history_admission import EnrollmentGrant, HistoryAdmission
from signed_store_source import SignedStoreSource
from statement_source import StatementSource


@pytest.mark.asyncio
async def test_authenticated_owner_chain_snapshot_and_anchored_floor(migrated_sync_url):
    from acl_service.interfaces.api.statement_routes import StatementBinding, router

    directory = Path(__file__).parent
    identity = json.loads((directory / 'fixture.json').read_bytes())
    fixture = json.loads(subprocess.check_output(['node', str(directory / 'owner-statement-fixture.mjs')]))
    tenant, now, principal = uuid4(), identity['now'], identity['genesis']
    token = uuid4().hex
    spec = dict(history_schema='acl_h_' + token, checkpoint_schema='acl_c_' + token,
                tenant=str(tenant), source=str(uuid4()))
    provision_empty_statement_source(migrated_sync_url, **spec)
    engine = create_engine(migrated_sync_url)
    store = PostgresHistoryStore(migrated_sync_url, **spec, statements=True)
    trust = {key: identity[key] for key in ('policy', 'jwks', 'pinnedIss')}
    graph = StatementSource(store, str(tenant), clock=lambda: now)
    scope = 's3rch-forum-agent'
    try:
        grant = EnrollmentGrant(principal, 'qualification', 'one-use-grant', now + 60)
        admission = HistoryAdmission(store, grant_for=lambda _: grant, clock=lambda: now, trust_at=lambda _: trust)
        admission.enroll(principal, json.dumps(identity['binding']).encode(), identity['signature'])
        graph.provision(scope, fixture['forum'], trust, now + 60, exclusive_grant=lambda *_: True,
                        rotation_mode='owner-chain')
        with pytest.raises(AdmissionRejected, match='rotation mode differs'):
            graph.check_scope(scope, rotation_mode='witnessed')
        graph.provision('witnessed', fixture['forum'], trust, now + 60, exclusive_grant=lambda *_: True)
        witnessed = graph.read('witnessed', now)['fence']
        with pytest.raises(AdmissionRejected):
            graph.append('witnessed', now, witnessed, fixture['rows'], statement_only=False)
        initial = graph.read(scope, now)['fence']
        with pytest.raises(AdmissionRejected):
            graph.append(scope, now, initial, fixture['rows'])
        damaged = [dict(fixture['rows'][0], record=dict(fixture['rows'][0]['record'], nextSig='A' * 86))]
        with pytest.raises(AdmissionRejected):
            graph.append(scope, now, initial, damaged, statement_only=False)
        graph.append(scope, now, initial, fixture['rows'], statement_only=False)

        initialize_statement_owner_chain_floors(store, scope, {}, expected_count=0)
        app = FastAPI()
        app.include_router(router, prefix='/api/v1')
        app.state.statement_bindings = {(tenant, 'service', scope): StatementBinding(
            scope, graph, owner_chain_floors=PostgresForumOwnerChainFloors(store), owner_chain_snapshot=True,
            owner_chain_resolve=True)}
        app.state.statement_slots = asyncio.Semaphore(2)
        app.state.rate_limiter = SimpleNamespace(allow=lambda *_: True)
        app.dependency_overrides[deps.require_matched_tenant] = lambda: tenant
        actor = SimpleNamespace(sub='service', scopes=['acl:statements:read', 'acl:statements:write'])
        app.dependency_overrides[deps.get_current_user] = lambda: actor
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            path = f'/api/v1/acl/sociacl/statements/{scope}'
            response = await client.post(path + '/snapshot', json={'evaluatedAt': now})
            assert response.status_code == 200
            assert response.json()['fence'] == graph.read(scope, now)['fence']
            snapshot = response.json()['snapshot']
            assert snapshot['history']['accounts'][0]['rotations'] == [fixture['rows'][0]['record']]
            assert snapshot['rows'] == fixture['rows'][1:]
            read_path = path + '/owner-chain-floor-read'
            assert (await client.post(read_path, json={'principal': principal})).json() == {
                'initialized': True, 'floor': None}
            resolve_path = path + '/owner-chain-resolve'
            request = {'key': fixture['rows'][0]['record']['nextKey'], 'evaluatedAt': now}
            assert (await client.post(resolve_path, json=request)).status_code == 403
            actor.scopes.append('acl:statements:resolve-owner-chain')
            assert (await client.post(resolve_path, json=request | {'evaluatedAt': now - 1})).status_code == 409
            assert (await client.post(resolve_path, json=request | {'key': principal})).json() == {
                'evaluatedAt': now, 'principal': None}
            advanced = await client.post(resolve_path, json=request)
            assert advanced.status_code == 200
            assert advanced.json() == {
                'evaluatedAt': now, 'principal': principal, 'before': None, 'floor': fixture['floor'],
                'fence': response.json()['fence']}
            assert (await client.post(resolve_path, json=request)).json() == advanced.json() | {
                'before': fixture['floor']}
            assert (await client.post(read_path, json={'principal': principal})).json() == {
                'initialized': True, 'floor': fixture['floor']}
            detached = {'minSeq': 2, 'headSeq': 2, 'headId': 'a' * 64}
            assert (await client.post(path + '/owner-chain-floor-advance', json={
                'principal': principal, 'expectedPrev': fixture['floor'], 'next': detached,
            })).status_code == 200
            assert (await client.post(resolve_path, json=request)).status_code == 409
            assert (await client.post(read_path, json={'principal': principal})).json() == {
                'initialized': True, 'floor': detached}
        store.append(principal, 0, json.dumps(identity['oidc-rotate']).encode())
        with pytest.raises(AdmissionRejected):
            graph.read(scope, now)
    finally:
        store.close()
        with engine.begin() as conn:
            for field in ('history_schema', 'checkpoint_schema'):
                conn.execute(text(f'DROP SCHEMA IF EXISTS "{spec[field]}" CASCADE'))
        engine.dispose()


def test_postgres_forum_commit_and_checkpoint(migrated_sync_url):
    suffix = uuid4().hex
    spec = dict(history_schema='acl_h_' + suffix, checkpoint_schema='acl_c_' + suffix,
                tenant=str(uuid4()), source=str(uuid4()))
    provision_empty_statement_source(migrated_sync_url, **spec)
    store = PostgresHistoryStore(migrated_sync_url, **spec, statements=True)
    engine = create_engine(migrated_sync_url)

    def verify(_accounts, doc, at, candidates, _statement_only, _update=None):
        return {'heads': {'owner': 0}, 'snapshot': {'rows': doc['rows'] + candidates}}

    source = StatementSource(store, spec['tenant'], clock=lambda: 100, verifier=verify)
    try:
        store.enroll('owner', b'fixture')
        source.provision('forum', 'fixture-forum', {}, 200, exclusive_grant=lambda *args: True)
        source.check_scope('forum', forum='fixture-forum')
        with pytest.raises(AdmissionRejected, match='forum differs'):
            source.check_scope('forum', forum='different-forum')

        with store._transaction(write=False, read_snapshot=True) as db:
            before = tuple(db.execute('SELECT revision,nonce,document FROM statement_scopes WHERE scope=?',
                                      ('forum',)).fetchone())
        update = {name: str(uuid4()) for name in ('botId', 'assignmentId', 'sessionId', 'taskId', 'deliveryId')}
        update.update(tenant=spec['tenant'], forumId='fixture-forum', principal='owner', sequence=1,
                      statementId='fixture-update', signature='SEA.fixture', status='completed', attestation='a' * 128)
        rows = [{'kind': 'object', 'record': {'object': 'fixture-update', 'owner': 'owner'}}]
        initial = source.read('forum', 100)['fence']

        def paused(_update):
            raise HistoryConflict('forum paused')

        with pytest.raises(HistoryConflict, match='forum paused'):
            source.append_forum_update('forum', 100, initial, rows, update, authorize_commit=paused)
        assert source.read('forum', 100)['snapshot']['rows'] == []
        source.append_forum_update('forum', 100, initial, rows, update, authorize_commit=lambda _: None)

        retained = source.read('forum', 100)
        source.append_forum_update('forum', 100, retained['fence'], [], update, authorize_commit=lambda _: None)
        assert source.read('forum', 100)['snapshot']['rows'] == rows
        with engine.begin() as conn:
            conn.execute(text(f'UPDATE "{spec["history_schema"]}".statement_scopes '
                              'SET revision=:revision, nonce=:nonce, document=:document WHERE scope=\'forum\''),
                         dict(zip(('revision', 'nonce', 'document'), before, strict=True)))
        with pytest.raises(AdmissionRejected, match='statement checkpoint mismatch'):
            source.check_scope('forum')
    finally:
        store.close()
        with engine.begin() as conn:
            for field in ('history_schema', 'checkpoint_schema'):
                conn.execute(text(f'DROP SCHEMA IF EXISTS "{spec[field]}" CASCADE'))
        engine.dispose()


def test_postgres_owner_chain_floor_cas_and_independent_restore(migrated_sync_url, monkeypatch):
    engine = create_engine(migrated_sync_url)
    stores = []

    def new_source(tenant):
        token = uuid4().hex
        spec = dict(history_schema='acl_h_' + token, checkpoint_schema='acl_c_' + token,
                    tenant=tenant, source=str(uuid4()))
        provision_empty_statement_source(migrated_sync_url, **spec)
        store = PostgresHistoryStore(migrated_sync_url, **spec, statements=True)
        stores.append((store, spec))
        store.enroll('owner', b'fixture')
        graph = StatementSource(store, tenant, clock=lambda: 100, verifier=lambda *args: {})
        for scope in ('forum', 'other'):
            graph.provision(scope, 'fixture-forum', {}, 200, exclusive_grant=lambda *args: True)
        return PostgresForumOwnerChainFloors(store), spec

    def guard():
        pass

    try:
        floors, spec = new_source(str(uuid4()))
        other_tenant, _ = new_source(str(uuid4()))
        # Emulate an older statement schema and install the paired tables in place.
        with engine.begin() as conn:
            for key in ('history_schema', 'checkpoint_schema'):
                conn.exec_driver_sql(f'DROP TABLE "{spec[key]}".forum_owner_chain_floors')
                conn.exec_driver_sql(f'DROP TABLE "{spec[key]}".forum_owner_chain_floor_scopes')
        with pytest.raises(StoreRejected):
            floors.read('forum', ['owner'], guard)
        install_statement_owner_chain_floors(migrated_sync_url, **spec)
        with pytest.raises(StoreRejected):
            install_statement_owner_chain_floors(migrated_sync_url, **spec)

        barrier = Barrier(2)
        initial = [OwnerChainFloor(1, 1, 'a' * 64), OwnerChainFloor(1, 1, 'b' * 64)]

        def compete(expected, candidates):
            def submit(candidate):
                barrier.wait(timeout=5)
                try:
                    floors.advance('forum', [('owner', expected, candidate)], guard)
                except HistoryConflict:
                    return None
                return candidate

            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(submit, candidates))
            assert outcomes.count(None) == 1
            return next(outcome for outcome in outcomes if outcome is not None)

        for operation in (lambda: floors.read('forum', ['owner'], guard),
                          lambda: floors.advance('forum', [('owner', None, initial[0])], guard)):
            with pytest.raises(StoreRejected):
                operation()
        for adapter, scope in ((floors, 'forum'), (other_tenant, 'forum')):
            initialize_statement_owner_chain_floors(adapter.store, scope, {}, expected_count=0)
        assert floors.read('forum', ['owner'], guard) == [None]
        first = compete(None, initial)
        tip = compete(first, [OwnerChainFloor(1, 2, 'c' * 64), OwnerChainFloor(1, 2, 'd' * 64)])
        assert floors.read('forum', ['owner', 'missing'], guard) == [tip, None]
        floors.advance('forum', [('owner', tip, tip), ('missing', None, None)], guard)
        for regression in (first, OwnerChainFloor(0, 3, 'e' * 64),
                           OwnerChainFloor(1, 2, 'f' * 64), None):
            with pytest.raises(HistoryConflict):
                floors.advance('forum', [('missing', None, first), ('owner', tip, regression)], guard)
        assert floors.read('forum', ['missing', 'owner'], guard) == [None, tip]
        export = {'owner': first.to_json()}
        with pytest.raises(ValueError, match='incomplete'):
            initialize_statement_owner_chain_floors(floors.store, 'other', export, expected_count=2)
        with pytest.raises(StoreRejected):
            floors.read('other', ['owner'], guard)
        monkeypatch.setattr('acl_service.infrastructure.forum_owner_chain_floor.MAX_FLOOR_PRINCIPALS', 2)
        initialize_statement_owner_chain_floors(floors.store, 'other', export, expected_count=1)
        assert floors.read('other', ['owner'], guard) == [first]
        with pytest.raises(StoreRejected):
            initialize_statement_owner_chain_floors(floors.store, 'other', {}, expected_count=0)
        with pytest.raises(HistoryConflict):
            floors.advance('other', [('owner', None, initial[0])], guard)
        def compete_for_capacity(principal):
            barrier.wait(timeout=5)
            try:
                floors.advance('other', [(principal, None, first)], guard)
            except AdmissionRejected:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(compete_for_capacity, ['first-new', 'second-new']))
        assert sorted(outcomes) == [False, True]
        with pytest.raises(AdmissionRejected, match='capacity'):
            floors.advance('other', [('owner', first, tip), ('overflow', None, first)], guard)
        assert floors.read('other', ['owner', 'overflow'], guard) == [first, None]
        floors.advance('other', [('owner', first, tip)], guard)
        assert floors.read('other', ['owner'], guard) == [tip]
        assert other_tenant.read('forum', ['owner'], guard) == [None]
        other_tenant.advance('forum', [('owner', None, first)], guard)
        assert floors.read('forum', ['owner'], guard) == [tip]

        with engine.begin() as conn:
            conn.exec_driver_sql(f'DELETE FROM "{spec["history_schema"]}".forum_owner_chain_floors')
        with pytest.raises(StoreRejected):
            floors.read('forum', ['owner'], guard)
        with pytest.raises(StoreRejected):
            floors.advance('forum', [('owner', None, first)], guard)
    finally:
        for store, spec in stores:
            store.close()
            with engine.begin() as conn:
                for key in ('history_schema', 'checkpoint_schema'):
                    conn.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{spec[key]}" CASCADE')
        engine.dispose()


def test_normal_migration_initializes_only_declared_empty_scope(migrated_sync_url, tmp_path, monkeypatch):
    from acl_service.migrate import install

    token = uuid4().hex
    spec = dict(history_schema='acl_h_' + token, checkpoint_schema='acl_c_' + token,
                tenant=str(uuid4()), source=str(uuid4()))
    provision_empty_statement_source(migrated_sync_url, **spec)
    engine = create_engine(migrated_sync_url)
    store = PostgresHistoryStore(migrated_sync_url, **spec, statements=True)
    try:
        store.enroll('owner', b'fixture')
        graph = StatementSource(store, spec['tenant'], clock=lambda: 100, verifier=lambda *args: {})
        for scope in ('forum', 'legacy'):
            graph.provision(scope, 'fixture-forum', {}, 200, exclusive_grant=lambda *args: True)
        with engine.begin() as conn:
            for schema in (spec['history_schema'], spec['checkpoint_schema']):
                conn.exec_driver_sql(f'DROP TABLE "{schema}".forum_owner_chain_floors')
                conn.exec_driver_sql(f'DROP TABLE "{schema}".forum_owner_chain_floor_scopes')

        postgres = tmp_path / 'postgres.json'
        postgres.write_text(json.dumps(dict(version=1, databaseUrl=migrated_sync_url, tenant=spec['tenant'],
            historySchema=spec['history_schema'], checkpointSchema=spec['checkpoint_schema'], source=spec['source'])))
        bindings = tmp_path / 'bindings.json'
        bindings.write_text(json.dumps(dict(version=1, bindings=[
            dict(tenant=spec['tenant'], subject='service', scope='forum', postgresFile=str(postgres),
                 initializeEmptyFloor=True),
            dict(tenant=spec['tenant'], subject='service', scope='legacy', postgresFile=str(postgres)),
        ])))
        for path in (postgres, bindings):
            path.chmod(0o600)
        monkeypatch.setenv('SOCIACL_STATEMENT_BINDINGS_FILE', str(bindings))
        role = make_url(migrated_sync_url).username
        install(engine, runtime_roles=(role,))
        floors = PostgresForumOwnerChainFloors(store)
        guard = lambda: None
        assert floors.read('forum', ['owner'], guard) == [None]
        with pytest.raises(StoreRejected):
            floors.read('legacy', ['owner'], guard)
        tip = OwnerChainFloor(1, 2, 'a' * 64)
        floors.advance('forum', [('owner', None, tip)], guard)
        install(engine, runtime_roles=(role,))
        assert floors.read('forum', ['owner'], guard) == [tip]
        with engine.begin() as conn:
            schema = spec['checkpoint_schema']
            conn.exec_driver_sql(f'DELETE FROM "{schema}".forum_owner_chain_floors')
            conn.exec_driver_sql(f'DELETE FROM "{schema}".forum_owner_chain_floor_scopes')
        with pytest.raises(StoreRejected):
            install(engine, runtime_roles=(role,))
        with pytest.raises(StoreRejected):
            floors.read('forum', ['owner'], guard)
    finally:
        store.close()
        with engine.begin() as conn:
            for schema in (spec['history_schema'], spec['checkpoint_schema']):
                conn.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
        engine.dispose()


def test_deployment_prepares_statement_schemas_with_existing_restricted_role(migrated_sync_url, tmp_path):
    from acl_service.infrastructure.media_postgres_settings import read_postgres_settings
    from acl_service.infrastructure.statement_source_setup import prepare_statement_source
    from acl_service.migrate import migrate_statement_floors

    nonce = uuid4().hex
    role = f'acl_test_{nonce}'
    history, checkpoint = f'acl_h_{nonce}', f'acl_c_{nonce}'
    tenant, source = uuid4(), uuid4()
    runtime_url = make_url(migrated_sync_url).set(username=role, password=nonce)
    postgres, bindings = tmp_path / 'postgres.json', tmp_path / 'bindings.json'
    postgres.write_text(json.dumps(dict(version=1, databaseUrl=runtime_url.render_as_string(hide_password=False),
        tenant=str(tenant), historySchema=history, checkpointSchema=checkpoint, source=str(source))))
    bindings.write_text(json.dumps(dict(version=1, bindings=[
        dict(tenant=str(tenant), subject='service', scope='forum', postgresFile=str(postgres),
             initializeEmptyFloor=True),
    ])))
    for path in (postgres, bindings):
        path.chmod(0o600)
    engine = create_engine(migrated_sync_url)
    try:
        with engine.begin() as db:
            db.exec_driver_sql(f'CREATE ROLE "{role}" LOGIN NOINHERIT PASSWORD \'{nonce}\'')
        prepare_statement_source(migrated_sync_url, str(bindings), runtime_role=role, tenant=tenant)
        owner = PostgresHistoryStore(None, history_schema=history, checkpoint_schema=checkpoint,
                                     tenant=str(tenant), source=str(source), statements=True, migration_engine=engine)
        try:
            owner.enroll('owner', b'fixture')
            graph = StatementSource(owner, str(tenant), clock=lambda: 100, verifier=lambda *args: {})
            graph.provision('forum', 'fixture-forum', {}, 200, exclusive_grant=lambda *args: True)
        finally:
            owner.close()
        store = read_postgres_settings(postgres, tenant).open(statements=True, read_snapshot=True)
        try:
            floors = PostgresForumOwnerChainFloors(store)
            tip = OwnerChainFloor(1, 2, 'a' * 64)
            guard = lambda: None
            with pytest.raises(StoreRejected):
                floors.read('forum', ['owner'], guard)
            migrate_statement_floors(engine, str(bindings), (role,), (tenant,))
            assert floors.read('forum', ['owner'], guard) == [None]
            floors.advance('forum', [('owner', None, tip)], guard)
            prepare_statement_source(migrated_sync_url, str(bindings), runtime_role=role, tenant=tenant)
            migrate_statement_floors(engine, str(bindings), (role,), (tenant,))
            assert floors.read('forum', ['owner'], guard) == [tip]
            with store.engine.begin() as db:
                assert not db.exec_driver_sql(f"SELECT has_schema_privilege('{history}', 'CREATE')").scalar_one()
        finally:
            store.close()
    finally:
        with engine.begin() as db:
            for schema in (history, checkpoint):
                db.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            db.exec_driver_sql(f'DROP ROLE IF EXISTS "{role}"')
        engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize("restricted_role", [False, True])
async def test_protected_recovery_restart_and_policy_refusal(tmp_path, migrated_sync_url, monkeypatch, restricted_role):
    base = Path(__file__).parent
    identity = json.loads((base / 'fixture.json').read_bytes())
    operations = json.loads((base / 'store-fixture.json').read_bytes())
    principal, now = identity['genesis'], identity['now']
    token = uuid4().hex
    spec = dict(history_schema='acl_h_' + token, checkpoint_schema='acl_c_' + token,
                tenant=str(uuid4()), source=str(uuid4()))
    tenant = UUID(spec['tenant'])
    provision_empty_media_source(migrated_sync_url, **spec)
    runtime_url = migrated_sync_url
    role = 'acl_recovery_' + token
    if restricted_role:
        password = uuid4().hex
        engine = create_engine(migrated_sync_url)
        try:
            with engine.begin() as connection:
                # Identifiers and password are generated lowercase hex, never input.
                connection.exec_driver_sql(f"CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE")
                for field in ('history_schema', 'checkpoint_schema'):
                    schema = spec[field]
                    connection.exec_driver_sql(f'GRANT USAGE ON SCHEMA "{schema}" TO {role}')
                    connection.exec_driver_sql(f'GRANT SELECT ON ALL TABLES IN SCHEMA "{schema}" TO {role}')
                    connection.exec_driver_sql(f'GRANT UPDATE ON "{schema}".source_marker TO {role}')
                history, checkpoint = spec['history_schema'], spec['checkpoint_schema']
                for schema, table in ((history, 'history_ciphertext'), (history, 'history_head_floors'),
                                      (checkpoint, 'ciphertext_heads')):
                    connection.exec_driver_sql(f'GRANT INSERT, UPDATE ON "{schema}".{table} TO {role}')
                connection.exec_driver_sql(f'GRANT UPDATE ON "{checkpoint}".authority_checkpoint TO {role}')
        finally:
            engine.dispose()
        runtime_url = make_url(migrated_sync_url).set(username=role, password=password).render_as_string(hide_password=False)
        engine = create_engine(runtime_url)
        try:
            with engine.begin() as connection, pytest.raises(ProgrammingError):
                connection.exec_driver_sql(f'CREATE TABLE "{spec["history_schema"]}".forbidden (id INTEGER)')
        finally:
            engine.dispose()
    trust = {key: identity[key] for key in ('policy', 'jwks', 'pinnedIss')}
    policy = dict(version=1, **{'from':now-1}, until=now+60,
                  trust=trust, activePrincipals=[principal])
    def private(name, value):
        path = tmp_path / name
        path.write_text(json.dumps(value))
        path.chmod(0o600)
        return str(path)
    policy_path = private('policy.json', policy)
    postgres_path = private('postgres.json', dict(version=1, databaseUrl=runtime_url,
        historySchema=spec['history_schema'], checkpointSchema=spec['checkpoint_schema'],
        tenant=spec['tenant'], source=spec['source']))
    bindings_path = private('bindings.json', dict(version=1, bindings=[dict(
        tenant=spec['tenant'], subject='owner', principal=principal,
        postgresFile=postgres_path, policyFile=policy_path)]))
    grant = EnrollmentGrant(principal, 'qualification', 'one-use-grant', now+60)
    def admission(store):
        return HistoryAdmission(store, grant_for=lambda _:grant, clock=lambda:now,
                                trust_at=lambda _:trust)
    store = PostgresHistoryStore(migrated_sync_url, **spec)
    try:
        admission(store).enroll(principal, json.dumps(identity['binding']).encode(), identity['signature'])
    finally:
        store.close()
    monkeypatch.setattr(api_config.settings, 'database_url', migrated_sync_url.replace('+psycopg', ''))
    monkeypatch.setattr(api_config.settings, 'acl_rate_limit_per_minute', 100)

    class LoseWriteResponse(httpx.ASGITransport):
        async def handle_async_request(self, request):
            response = await super().handle_async_request(request)
            if request.method == 'POST' and response.status_code == 200:
                await response.aclose()
                raise httpx.ReadError('synthetic return-path loss', request=request)
            return response

    @asynccontextmanager
    async def restart():
        bindings = load_signed_store_bindings({'SOCIACL_SIGNED_STORE_BINDINGS_FILE':bindings_path},
            source_factory=lambda settings, reader:SignedStoreSource(settings.open(), reader, clock=lambda:now))
        source = bindings[(tenant, 'owner')].writer
        app = create_app(test_event_sink=[], signed_store_bindings=bindings)
        app.dependency_overrides[deps.get_current_user] = lambda:AuthMeResponse(sub='owner', tenant_id=tenant)
        app.dependency_overrides[deps.get_current_tenant_from_token] = lambda:tenant
        try:
            async with LifespanManager(app), httpx.AsyncClient(transport=LoseWriteResponse(app=app),
                base_url='http://acl/api/v1/acl/sociacl/keyring/recovery/',
                headers={'X-Tenant-ID':str(tenant)}) as client:
                yield client, source
        finally:
            source.store.close()

    async def lost(client, name):
        with pytest.raises(httpx.ReadError, match='synthetic return-path loss'):
            await client.post('operations', json=operations[name])

    async def expect(client, generation, current, pending):
        for slot, name in (('current', current), ('pending', pending)):
            response = await client.get('rows/' + slot)
            assert response.status_code == 200
            assert response.headers['cache-control'] == 'no-store'
            assert response.json()['generation'] == generation
            assert response.json()['row'] == (operations[name]['row'] if name else None)

    try:
        async with restart() as (client, _):
            async def competing_write():
                try:
                    return (await client.post('operations', json=operations['current'])).status_code
                except httpx.ReadError:
                    return 200
            results = sorted(await asyncio.gather(competing_write(), competing_write()))
            assert results[0] == 200 and results[1] in (403, 409)

        async with restart() as (client, source):
            await expect(client, 1, 'current', None)
            policy['activePrincipals'] = []
            private('policy.json', policy)
            assert (await client.get('rows/current')).status_code == 403
            assert (await client.post('operations', json=operations['pending'])).status_code == 403
            assert source.store.read_ciphertext(principal, 'recovery')[0] == 1
            policy['activePrincipals'] = [principal]
            private('policy.json', policy)
            await lost(client, 'pending')
        async with restart() as (client, source):
            await expect(client, 2, 'current', 'pending')
            authority = PostgresHistoryStore(migrated_sync_url, **spec)
            try:
                for name in ('wallet', 'rotate-v4-wallet'):
                    admission(authority).admit(principal, json.dumps(identity[name]).encode())
            finally:
                authority.close()
            await lost(client, 'commit')
        async with restart() as (client, _):
            await expect(client, 3, 'pending', None)
            await lost(client, 'deleteCommitted')
        async with restart() as (client, _):
            await expect(client, 4, None, None)
    finally:
        engine = create_engine(migrated_sync_url)
        try:
            with engine.begin() as connection:
                for field in ('history_schema', 'checkpoint_schema'):
                    connection.execute(text(f'DROP SCHEMA IF EXISTS "{spec[field]}" CASCADE'))
                if restricted_role:
                    connection.exec_driver_sql(f'DROP ROLE {role}')
        finally:
            engine.dispose()
