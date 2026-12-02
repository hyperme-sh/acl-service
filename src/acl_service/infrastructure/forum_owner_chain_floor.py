"""Monotonic forum floors in the protected PostgreSQL statement source."""
from dataclasses import dataclass
import re

from acl_service.domain.history_store import HistoryConflict
from acl_service.domain.keyring_store import StoreRejected


MAX_SEQUENCE = 2**53 - 1
FLOOR_TABLES = tuple(
    f"CREATE TABLE {prefix}forum_owner_chain_floors ("
    f"scope TEXT NOT NULL REFERENCES {prefix}{scope_table}(scope), "
    "principal TEXT NOT NULL, min_seq BIGINT NOT NULL CHECK(min_seq >= 0), "
    f"head_seq BIGINT NOT NULL CHECK(head_seq BETWEEN min_seq AND {MAX_SEQUENCE}), "
    "head_id TEXT NOT NULL CHECK(head_id ~ '^[0-9a-f]{64}$'), PRIMARY KEY(scope, principal))"
    for prefix, scope_table in (("", "statement_scopes"), ("freshness.", "statement_checkpoints"))
)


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
        if db.execute(
            "SELECT 1 FROM statement_scopes JOIN freshness.statement_checkpoints USING (scope) WHERE scope=?",
            (scope,),
        ).fetchone() is None:
            raise StoreRejected()
        query = ("SELECT principal, min_seq, head_seq, head_id FROM {}forum_owner_chain_floors "
                 "WHERE scope=? AND principal=ANY(?)")
        rows = dict((row[0], OwnerChainFloor(*row[1:])) for row in db.execute(query.format(""), (scope, principals)))
        checkpoint = dict((row[0], OwnerChainFloor(*row[1:]))
                          for row in db.execute(query.format("freshness."), (scope, principals)))
        if rows != checkpoint:
            raise StoreRejected()
        return rows

    def read(self, scope, principals, cancel):
        with self.store._transaction(write=False, read_snapshot=True, before_commit=cancel) as db:
            cancel()
            rows = self._read(db, scope, principals)
            return [rows.get(principal) for principal in principals]

    def advance(self, scope, changes, cancel):
        # A non-snapshot transaction takes both source marker locks even without
        # rewriting the separately maintained identity authority checkpoint.
        with self.store._transaction(write=False, before_commit=cancel) as db:
            cancel()
            rows = self._read(db, scope, [principal for principal, _, _ in changes])
            pending = []
            for principal, expected, next_floor in changes:
                current = rows.get(principal)
                if current != expected or (current is not None and
                                           (next_floor is None or not current.allows(next_floor))):
                    raise HistoryConflict("owner-chain floor changed")
                if current != next_floor:
                    pending.append((scope, principal, next_floor.min_seq, next_floor.head_seq, next_floor.head_id))
            if not pending:
                return
            for prefix in ("", "freshness."):
                db.executemany(
                    f"INSERT INTO {prefix}forum_owner_chain_floors (scope, principal, min_seq, head_seq, head_id) "
                    "VALUES (?,?,?,?,?) ON CONFLICT (scope, principal) DO UPDATE "
                    "SET min_seq=excluded.min_seq, head_seq=excluded.head_seq, head_id=excluded.head_id",
                    pending,
                )
