"""Prepare a declared source using the existing ACL database owner and runtime."""
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from acl_service.infrastructure.media_postgres_settings import read_postgres_settings
from acl_service.infrastructure.postgres_history_store import PostgresHistoryStore
from acl_service.infrastructure.postgres_media_provision import provision_empty_statement_source
from acl_service.infrastructure.statement_bindings import MAX_CONFIG_BYTES, _path, _private_file, parse_settings


def prepare_statement_source(owner_url, bindings_file, *, runtime_role, tenant, current=None):
    with _private_file(_path(bindings_file)) as file:
        binding, = parse_settings(file.read(MAX_CONFIG_BYTES + 1))
    if binding.tenant != tenant or not binding.initialize_empty_floor:
        raise ValueError('Expected a declared empty PostgreSQL floor scope for this tenant')
    source = read_postgres_settings(binding.postgres_file, tenant)
    owner, runtime = (make_url(url) for url in (owner_url, source.database_url))
    if (source.active_media_index or runtime.username != runtime_role or owner.username == runtime_role
            or (owner.drivername, owner.host, owner.port, owner.database)
            != (runtime.drivername, runtime.host, runtime.port, runtime.database)):
        raise ValueError('Expected separate ACL roles on the same PostgreSQL database')
    spec = dict(history_schema=source.history_schema, checkpoint_schema=source.checkpoint_schema,
                tenant=source.tenant, source=source.source)
    engine = create_engine(owner, connect_args={'connect_timeout': 3})
    try:
        with engine.begin() as lock:
            lock.exec_driver_sql("SET LOCAL lock_timeout = '3000ms'")
            lock.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:source, 0))"),
                         {'source': 'acl-statement-source:' + source.history_schema})
            if current is not None:
                current()
            count, owned = lock.execute(text("""
                SELECT count(*), bool_and(pg_get_userbyid(nspowner) = current_user)
                FROM pg_namespace WHERE nspname IN (:history, :checkpoint)
            """), {'history': source.history_schema, 'checkpoint': source.checkpoint_schema}).one()
            if count == 0:
                provision_empty_statement_source(owner, before_commit=current, **spec)
            elif count != 2 or not owned:
                raise ValueError('Statement schemas must be absent or both owned by the migration role')
            PostgresHistoryStore(None, migration_engine=engine, statements=True, read_snapshot=True, **spec)
            _grant_statement_runtime(lock, source, runtime_role, test_signup=binding.test_signup is not None)
            if current is not None:
                current()
    finally:
        engine.dispose()


def _grant_statement_runtime(db, source, runtime_role, *, test_signup=False):
    quote = db.dialect.identifier_preparer.quote_identifier
    role = quote(runtime_role)
    history, checkpoint = (quote(name) for name in (source.history_schema, source.checkpoint_schema))
    db.exec_driver_sql(f'GRANT USAGE ON SCHEMA {history}, {checkpoint} TO {role}')
    db.exec_driver_sql(f"""
        GRANT SELECT ON {history}.source_marker, {history}.statement_tenant,
            {history}.history_accounts, {history}.history_entries, {history}.history_head_floors,
            {history}.history_ciphertext, {history}.statement_scopes, {checkpoint}.source_marker,
            {checkpoint}.authority_checkpoint, {checkpoint}.ciphertext_heads,
            {checkpoint}.statement_checkpoints TO {role};
        GRANT UPDATE (id) ON {history}.source_marker, {checkpoint}.source_marker TO {role};
        GRANT UPDATE (digest) ON {checkpoint}.authority_checkpoint TO {role};
        GRANT INSERT, UPDATE ON {history}.history_head_floors, {history}.statement_scopes,
            {checkpoint}.statement_checkpoints TO {role};
    """)
    if test_signup:
        db.exec_driver_sql(f'''
            GRANT INSERT, DELETE ON {history}.history_accounts, {checkpoint}.ciphertext_heads TO {role};
            GRANT DELETE ON {history}.history_head_floors TO {role};
        ''')
