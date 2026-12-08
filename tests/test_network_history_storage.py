"""Exercise network journal SQL and the shared-database migration boundary."""
from contextlib import contextmanager
from unittest.mock import MagicMock

import pytest
from sqlalchemy import create_engine

from acl_service.domain.network_history import NetworkHistoryUnavailable
from acl_service.infrastructure.network_history_store import NetworkJournalTransaction
from acl_service.migrate import install_network_history


def test_postgres_migration_needs_only_its_schema_and_grants_runtime_usage():
    db = MagicMock()
    db.scalar.side_effect = [True, None]
    db.dialect.identifier_preparer.quote_identifier.return_value = '"network_runtime"'
    engine = MagicMock()
    engine.begin.return_value.__enter__.return_value = db
    install_network_history(engine, runtime_role="network_runtime")
    sql = [call.args[0] for call in db.exec_driver_sql.call_args_list]
    assert not any(statement.startswith("CREATE SCHEMA") for statement in sql)
    assert any('GRANT USAGE ON SCHEMA acl_service TO "network_runtime"' in statement for statement in sql)
    assert sum(statement.startswith("CREATE TABLE history_") for statement in sql) == 3


@contextmanager
def journal(engine, path):
    with engine.begin() as db:
        db.exec_driver_sql("ATTACH DATABASE ? AS acl_service", (str(path),))
        yield db, NetworkJournalTransaction(db, "example.test")


def test_restored_tables_preserve_founder_admission_facts_and_floor(tmp_path):
    import shutil
    before, after = tmp_path / "network.sqlite", tmp_path / "restored.sqlite"
    engine = create_engine("sqlite://")
    genesis = {"kind": "network-genesis", "principal": "example.test"}
    entry = {"record": {"kind": "network-cancel"}, "adminSigner": "verified", "recordedAt": 111}
    with journal(engine, before) as (db, tx):
        db.exec_driver_sql("CREATE TABLE acl_service.history_accounts(principal TEXT PRIMARY KEY, genesis BLOB, founder_key TEXT)")
        db.exec_driver_sql("CREATE TABLE acl_service.history_entries(principal TEXT, revision INTEGER, entry BLOB)")
        db.exec_driver_sql("CREATE TABLE acl_service.history_head_floors(principal TEXT PRIMARY KEY, head INTEGER, head_id TEXT)")
        assert tx.read() is None and tx.founder() is None
        tx.enroll(genesis, "founder", "genesis-id")
        tx.append(entry, 1, "cancel-id")
    engine.dispose()
    shutil.copyfile(before, after)
    with journal(engine, after) as (db, tx):
        state = tx.read()
        assert tx.founder() == state.founder == "founder"
        assert state.genesis == genesis and state.entries == [entry]
        assert state.floor == {"headSeq": 1, "headId": "cancel-id"}
        db.exec_driver_sql("DELETE FROM acl_service.history_entries")
        with pytest.raises(NetworkHistoryUnavailable):
            tx.read()
    engine.dispose()
