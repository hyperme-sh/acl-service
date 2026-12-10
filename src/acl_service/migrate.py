"""Install ACL storage with the deployment database owner."""
import argparse
import os
from importlib.resources import files
from pathlib import Path
from uuid import UUID
from sqlalchemy import create_engine, text
from acl_service.infrastructure.db_url import sync_database_url


def install(engine, *, statement_bindings_file=None, runtime_roles=("controlplane", "controlplane_app")):
    with engine.begin() as db:
        db.exec_driver_sql("SELECT pg_advisory_xact_lock(hashtextextended(current_schema(),0))")
        db.exec_driver_sql(files('acl_service').joinpath('migrations/0001_events.sql').read_text())
        for role in runtime_roles:
            if db.scalar(text('SELECT 1 FROM pg_roles WHERE rolname=:role'), {'role':role}) is None:
                continue
            quoted=db.dialect.identifier_preparer.quote_identifier(role)
            db.exec_driver_sql(f'GRANT USAGE ON SCHEMA public TO {quoted}')
            db.exec_driver_sql(f'GRANT SELECT, INSERT ON event_inbox, service_outbox, service_tenants TO {quoted}')
            db.exec_driver_sql(f'GRANT UPDATE (delivered_at) ON service_outbox TO {quoted}')

    migrate_statement_floors(engine, statement_bindings_file, runtime_roles)


def install_owner_schema(engine, tenants, *, statement_bindings_file=None):
    """Initialize the dedicated ACL database without changing legacy shared storage."""
    tenant_ids = tuple(UUID(str(tenant)) for tenant in tenants)
    if not tenant_ids or any(tenant.int == 0 for tenant in tenant_ids):
        raise ValueError("Explicit ACL tenant IDs required")
    migrations = files("acl_service").joinpath("migrations")
    with engine.begin() as db:
        if db.execute(text("SELECT current_database(), current_user")).one() != ("acl", "acl_migration"):
            raise ValueError("The dedicated ACL database and migration role are required")
        db.exec_driver_sql("SELECT pg_advisory_xact_lock(hashtextextended('acl_service', 0))")
        db.exec_driver_sql("SET LOCAL search_path TO acl_service, pg_catalog")
        if not db.scalar(text("""
            SELECT current_schema() = 'acl_service'
              AND pg_get_userbyid(nspowner) = 'acl_migration'
              AND NOT pg_has_role('acl_runtime', 'acl_migration', 'MEMBER')
            FROM pg_namespace WHERE nspname = 'acl_service'
        """)):
            raise ValueError("The dedicated ACL migration and runtime ownership are required")

        db.exec_driver_sql(migrations.joinpath("0001_events.sql").read_text())
        db.exec_driver_sql("""
            CREATE TABLE IF NOT EXISTS acl_service.schema_revisions (
                revision integer PRIMARY KEY
            )
        """)
        if db.scalar(text("SELECT 1 FROM acl_service.schema_revisions WHERE revision = 2")) is None:
            db.exec_driver_sql(migrations.joinpath("0002_owner_policy.sql").read_text())
            db.exec_driver_sql("INSERT INTO acl_service.schema_revisions VALUES (2)")
        if db.scalar(text("SELECT 1 FROM acl_service.schema_revisions WHERE revision = 3")) is None:
            db.exec_driver_sql(migrations.joinpath("0003_es384_principal.sql").read_text())
            db.exec_driver_sql("INSERT INTO acl_service.schema_revisions VALUES (3)")
        _install_network_history(db, "acl_runtime")
        db.execute(text("INSERT INTO acl_service.service_tenants (tenant_id) VALUES (:id) ON CONFLICT DO NOTHING"),
                   [{"id": tenant} for tenant in tenant_ids])

        db.exec_driver_sql("GRANT USAGE ON SCHEMA acl_service TO acl_runtime")
        db.exec_driver_sql("""
            GRANT SELECT, INSERT ON acl_service.event_inbox, acl_service.service_outbox,
                acl_service.service_tenants, acl_service.sociacl_checkpoint_requests TO acl_runtime;
            GRANT UPDATE (delivered_at) ON acl_service.service_outbox TO acl_runtime;
            GRANT SELECT, INSERT, UPDATE ON acl_service.sociacl_share_links,
                acl_service.sociacl_recovery_sessions, acl_service.sociacl_witness_policy,
                acl_service.sociacl_keyring_state TO acl_runtime;
            GRANT SELECT, INSERT, UPDATE, DELETE ON acl_service.acl_casbin_rules TO acl_runtime;
            GRANT USAGE ON SEQUENCE acl_service.acl_casbin_rules_id_seq TO acl_runtime;
            GRANT EXECUTE ON FUNCTION acl_service.sociacl_share_lookup_by_hash(varchar) TO acl_runtime;
        """)


    migrate_statement_floors(engine, statement_bindings_file, ("acl_runtime",), tenant_ids)


def install_network_history(engine, *, runtime_role):
    """Install the network journal in the deployment-owned acl_service schema."""
    with engine.begin() as db:
        db.exec_driver_sql("SELECT pg_advisory_xact_lock(hashtextextended('acl_service', 0))")
        if not db.scalar(text("""
            SELECT pg_get_userbyid(nspowner) = current_user
              AND NOT pg_has_role(:role, current_user, 'MEMBER')
            FROM pg_namespace WHERE nspname = 'acl_service'
        """), {"role": runtime_role}):
            raise ValueError("Separate ACL schema owner and runtime role required")
        db.exec_driver_sql("SET LOCAL search_path TO acl_service, pg_catalog")
        db.exec_driver_sql("""
            CREATE TABLE IF NOT EXISTS acl_service.schema_revisions (revision integer PRIMARY KEY)
        """)
        _install_network_history(db, runtime_role)


def _install_network_history(db, runtime_role):
    from acl_service.infrastructure.postgres_media_provision import HISTORY_TABLES
    if db.scalar(text("SELECT 1 FROM acl_service.schema_revisions WHERE revision = 3")) is None:
        for ddl in HISTORY_TABLES:
            db.exec_driver_sql(ddl)
        db.exec_driver_sql("ALTER TABLE history_accounts ADD COLUMN founder_key text NOT NULL")
        db.exec_driver_sql("""
            ALTER TABLE history_head_floors ADD COLUMN head_id text NOT NULL
                CHECK (head_id ~ '^[0-9a-f]{64}$')
        """)
        db.exec_driver_sql("INSERT INTO acl_service.schema_revisions VALUES (3)")
    role = db.dialect.identifier_preparer.quote_identifier(runtime_role)
    db.exec_driver_sql(f"""
        GRANT USAGE ON SCHEMA acl_service TO {role};
        GRANT SELECT, INSERT ON acl_service.history_accounts, acl_service.history_entries,
            acl_service.history_head_floors TO {role};
        GRANT UPDATE (head, head_id) ON acl_service.history_head_floors TO {role};
    """)


def migrate_statement_floors(engine, bindings_file, runtime_roles, tenant_ids=None, *, before_commit=None):
    if bindings_file is None:
        bindings_file = os.environ.get("SOCIACL_STATEMENT_BINDINGS_FILE")
    if bindings_file is None:
        return
    from sqlalchemy.engine import make_url
    from acl_service.infrastructure.forum_owner_chain_floor import migrate_empty_statement_scope
    from acl_service.infrastructure.media_postgres_settings import read_postgres_settings
    from acl_service.infrastructure.postgres_history_store import PostgresHistoryStore
    from acl_service.infrastructure.statement_bindings import MAX_CONFIG_BYTES, _path, _private_file, parse_settings

    with _private_file(_path(bindings_file)) as stream:
        bindings = parse_settings(stream.read(MAX_CONFIG_BYTES + 1))
    migrated = set()
    for binding in bindings:
        if not binding.initialize_empty_floor:
            continue
        if tenant_ids is not None and binding.tenant not in tenant_ids:
            raise ValueError("Statement binding tenant is outside the owner migration")
        source = read_postgres_settings(binding.postgres_file, binding.tenant)
        role = make_url(source.database_url).username
        if role not in runtime_roles or source.active_media_index:
            raise ValueError("Statement binding must use the deployment runtime role")
        key = (source.history_schema, source.checkpoint_schema, binding.tenant, source.source, binding.scope, role)
        if key in migrated:
            continue
        store = PostgresHistoryStore(None, history_schema=source.history_schema, checkpoint_schema=source.checkpoint_schema,
                                     tenant=source.tenant, source=source.source, statements=True, migration_engine=engine)
        with store._transaction(write=False, before_commit=before_commit) as db:
            migrate_empty_statement_scope(db, binding.scope, role)
        migrated.add(key)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--database-url-file',type=Path,required=True)
    parser.add_argument('--runtime-role',action='append',dest='runtime_roles')
    parser.add_argument("--owner-schema", action="store_true")
    parser.add_argument("--tenant-id", action="append", type=UUID, default=[])
    parser.add_argument("--statement-bindings-file")
    args = parser.parse_args()
    if args.owner_schema and (args.runtime_roles or not args.tenant_id):
        parser.error("--owner-schema requires --tenant-id and uses the fixed ACL runtime role")
    if args.tenant_id and not args.owner_schema:
        parser.error("--tenant-id requires --owner-schema")
    engine = create_engine(sync_database_url(args.database_url_file.read_text().strip()))
    try:
        if args.owner_schema:
            install_owner_schema(engine, args.tenant_id, statement_bindings_file=args.statement_bindings_file)
        else:
            install(engine, statement_bindings_file=args.statement_bindings_file, runtime_roles=args.runtime_roles or ("controlplane", "controlplane_app"))
    finally:
        engine.dispose()


if __name__=='__main__':main()
