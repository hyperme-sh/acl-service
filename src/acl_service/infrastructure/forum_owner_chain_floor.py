"""Monotonic forum floors in the protected PostgreSQL statement source."""
from dataclasses import dataclass
import re

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.domain.keyring_store import StoreRejected


MAX_SEQUENCE = 2**53 - 1
MAX_FLOOR_PRINCIPALS = 4096
_SCHEMA_SCOPES = (("", "statement_scopes"), ("freshness.", "statement_checkpoints"))
FLOOR_TABLES = tuple(
    sql
    for prefix, scope_table in _SCHEMA_SCOPES
    for sql in (
        f"CREATE TABLE {prefix}forum_owner_chain_floor_scopes ("
        f"scope TEXT PRIMARY KEY REFERENCES {prefix}{scope_table}(scope), "
        "principal_limit BIGINT NOT NULL CHECK(principal_limit > 0))",
        f"CREATE TABLE {prefix}forum_owner_chain_floors ("
        f"scope TEXT NOT NULL REFERENCES {prefix}forum_owner_chain_floor_scopes(scope), "
        "principal TEXT NOT NULL, min_seq BIGINT NOT NULL CHECK(min_seq >= 0), "
        f"head_seq BIGINT NOT NULL CHECK(head_seq BETWEEN min_seq AND {MAX_SEQUENCE}), "
        "head_id TEXT NOT NULL CHECK(head_id ~ '^[0-9a-f]{64}$'), PRIMARY KEY(scope, principal))",
    )
)


def valid_floor_principal(principal):
    return isinstance(principal, str) and re.fullmatch(r"[!-~]{1,512}", principal) is not None


@dataclass(frozen=True)
class OwnerChainFloor:
    min_seq: int
    head_seq: int
    head_id: str

    @classmethod
    def parse(cls, value):
        if not isinstance(value, dict) or set(value) != {"minSeq", "headSeq", "headId"}:
            raise ValueError("invalid floor fields")
        minimum, head, anchor = value["minSeq"], value["headSeq"], value["headId"]
        if (type(minimum) is not int or type(head) is not int
                or not 0 <= minimum <= head <= MAX_SEQUENCE
                or not isinstance(anchor, str) or not re.fullmatch(r"[0-9a-f]{64}", anchor)):
            raise ValueError("invalid floor")
        return cls(minimum, head, anchor)

    def to_json(self):
        return {"minSeq": self.min_seq, "headSeq": self.head_seq, "headId": self.head_id}

    def allows(self, next_floor):
        return (next_floor.min_seq >= self.min_seq and next_floor.head_seq >= self.head_seq
                and (next_floor.head_seq != self.head_seq or next_floor.head_id == self.head_id))


class PostgresForumOwnerChainFloors:
    """Use the same source lock and independent restore boundary as statements."""

    def __init__(self, store):
        self.store = store

    @staticmethod
    def _read(db, scope, principals):
        query = """
            SELECT {side}, s.principal_limit, f.principal, f.min_seq, f.head_seq, f.head_id
            FROM {schema}forum_owner_chain_floor_scopes s
            LEFT JOIN {schema}forum_owner_chain_floors f ON f.scope=s.scope AND f.principal=ANY(?)
            WHERE s.scope=?
        """
        limits = [None, None]
        floors = [{}, {}]
        for side, limit, principal, min_seq, head_seq, head_id in db.execute(
            query.format(side=0, schema="") + " UNION ALL " + query.format(side=1, schema="freshness."),
            (principals, scope, principals, scope),
        ):
            limits[side] = limit
            if principal is not None:
                floors[side][principal] = OwnerChainFloor(min_seq, head_seq, head_id)
        if limits[0] is None or limits[0] != limits[1] or floors[0] != floors[1]:
            raise StoreRejected()
        return floors[0], limits[0]

    def read(self, scope, principals, cancel):
        with self.store._transaction(write=False, read_snapshot=True, before_commit=cancel) as db:
            cancel()
            rows, _ = self._read(db, scope, principals)
            return [rows.get(principal) for principal in principals]

    def advance(self, scope, changes, cancel):
        # A non-snapshot transaction takes both source marker locks even without
        # rewriting the separately maintained identity authority checkpoint.
        with self.store._transaction(write=False, before_commit=cancel) as db:
            cancel()
            rows, principal_limit = self._read(db, scope, [principal for principal, _, _ in changes])
            self._advance(db, scope, changes, rows, principal_limit)

    @staticmethod
    def _advance(db, scope, changes, rows, principal_limit):
        pending = []
        new_principals = 0
        for principal, expected, next_floor in changes:
            current = rows.get(principal)
            if current != expected or (current is not None and
                                       (next_floor is None or not current.allows(next_floor))):
                raise HistoryConflict("owner-chain floor changed")
            if current != next_floor:
                new_principals += current is None
                pending.append((scope, principal, next_floor.min_seq, next_floor.head_seq, next_floor.head_id))
        if not pending:
            return
        if new_principals:
            counts = [
                db.execute(f"SELECT count(*) FROM {prefix}forum_owner_chain_floors WHERE scope=?", (scope,))
                .scalar_one()
                for prefix, _ in _SCHEMA_SCOPES
            ]
            if counts[0] != counts[1]:
                raise StoreRejected()
            if counts[0] + new_principals > principal_limit:
                raise AdmissionRejected("owner-chain floor capacity")
        for prefix, _ in _SCHEMA_SCOPES:
            db.executemany(
                f"INSERT INTO {prefix}forum_owner_chain_floors (scope, principal, min_seq, head_seq, head_id) "
                "VALUES (?,?,?,?,?) ON CONFLICT (scope, principal) DO UPDATE "
                "SET min_seq=excluded.min_seq, head_seq=excluded.head_seq, head_id=excluded.head_id",
                pending,
            )


def initialize_statement_owner_chain_floors(store, scope, exported_floors, *, expected_count):
    """Install the complete prior scope's floor export once, using an operator connection.

    Exported floors are a mapping from principal to its wire-format floor. The
    expected count comes from the same frozen source snapshot as that export.
    An empty export is valid for a scope that has never retained a floor.
    """
    if not isinstance(scope, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", scope):
        raise ValueError("invalid statement scope")
    if (not isinstance(exported_floors, dict) or type(expected_count) is not int
            or len(exported_floors) != expected_count):
        raise ValueError("incomplete owner-chain floor export")
    rows = []
    for principal, value in exported_floors.items():
        if not valid_floor_principal(principal):
            raise ValueError("invalid floor principal")
        floor = OwnerChainFloor.parse(value)
        rows.append((scope, principal, floor.min_seq, floor.head_seq, floor.head_id))

    with store._transaction(write=False) as db:
        # A plain INSERT refuses repeated initialization or independent restore
        # of one marker. The graph-scope foreign keys reject unprovisioned scopes.
        principal_limit = max(MAX_FLOOR_PRINCIPALS, expected_count)
        for prefix, _ in _SCHEMA_SCOPES:
            db.execute(f"INSERT INTO {prefix}forum_owner_chain_floor_scopes (scope, principal_limit) VALUES (?,?)",
                       (scope, principal_limit))
            if rows:
                db.executemany(
                    f"INSERT INTO {prefix}forum_owner_chain_floors (scope, principal, min_seq, head_seq, head_id) "
                    "VALUES (?,?,?,?,?)", rows,
                )


def migrate_empty_statement_scope(db, scope, runtime_role):
    """Prepare a declared never-used floor under the protected source lock."""
    from acl_service.infrastructure.postgres_history_store import scope_name

    history, checkpoint = scope_name(db.history), scope_name(db.checkpoint)
    schemas = (history, checkpoint)
    tables = ('forum_owner_chain_floor_scopes', 'forum_owner_chain_floors')
    present = [
        db.execute('SELECT to_regclass(?) IS NOT NULL', (f'{schema}.{table}',)).scalar_one()
        for schema in schemas for table in tables
    ]
    if any(present) and not all(present):
        raise StoreRejected()
    if not any(present):
        for sql in FLOOR_TABLES:
            db.execute(sql)
    markers = [
        db.execute(f'SELECT principal_limit FROM {prefix}forum_owner_chain_floor_scopes WHERE scope=?',
                   (scope,)).fetchone()
        for prefix, _ in _SCHEMA_SCOPES
    ]
    if markers[0] != markers[1]:
        raise StoreRejected()
    if markers[0] is None:
        for prefix, _ in _SCHEMA_SCOPES:
            db.execute(f'INSERT INTO {prefix}forum_owner_chain_floor_scopes VALUES (?,?)',
                       (scope, MAX_FLOOR_PRINCIPALS))

    quote = db.connection.dialect.identifier_preparer.quote_identifier
    role = quote(runtime_role)
    for schema in schemas:
        db.execute(f'GRANT SELECT ON {schema}.{tables[0]} TO {role}')
        db.execute(f'GRANT SELECT, INSERT, UPDATE ON {schema}.{tables[1]} TO {role}')
