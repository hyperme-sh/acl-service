"""Enroll a CI-signed public genesis with the deployment lane's founding public key."""
import argparse
import json
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError

from acl_service.domain.network_history import NetworkHistory
from acl_service.infrastructure.db_url import sync_database_url
from acl_service.infrastructure.network_history_store import NetworkHistoryStore
from acl_service.infrastructure.statement_bindings import _unique


def enroll_network_genesis(engine, principal, founder_key, record):
    history = NetworkHistory(NetworkHistoryStore(engine), {principal: founder_key})
    return history.enroll(principal, record)


def read_network_history(engine, principal):
    """Resolve the restored history with its enrolled public founder."""
    return NetworkHistory(NetworkHistoryStore(engine), {}).current(principal)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url-file", required=True, type=Path)
    parser.add_argument("--principal", required=True)
    parser.add_argument("--founder-key", required=True)
    parser.add_argument("--genesis-file", required=True, type=Path)
    args = parser.parse_args()
    try:
        engine = create_engine(sync_database_url(args.database_url_file.read_text().strip()))
        try:
            record = json.loads(args.genesis_file.read_bytes(), object_pairs_hook=_unique)
            result = enroll_network_genesis(engine, args.principal, args.founder_key, record)
            print(json.dumps(result, allow_nan=False))
        finally:
            engine.dispose()
    except (OSError, LookupError, ValueError, RuntimeError, SQLAlchemyError):
        parser.exit(1, "Network genesis enrollment failed.\n")


if __name__ == "__main__":
    main()
