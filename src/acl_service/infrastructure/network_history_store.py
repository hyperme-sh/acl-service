"""Network journals in the ACL owner's enrolled history tables and head floors."""
from contextlib import contextmanager
import json

from sqlalchemy import text

from acl_service.domain.history_store import HistorySnapshot
from acl_service.domain.network_history import NetworkHistoryUnavailable, NetworkJournal


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


class NetworkJournalTransaction:
    def __init__(self, db, principal):
        self.db = db
        self.principal = principal

    def _execute(self, sql, **params):
        return self.db.execute(text(sql), {"principal": self.principal, **params})

    def founder(self):
        return self._execute(
            "SELECT founder_key FROM acl_service.history_accounts WHERE principal=:principal"
        ).scalar_one_or_none()

    def read(self):
        record = self._execute(
            """SELECT a.genesis, a.founder_key, f.head, f.head_id FROM acl_service.history_accounts a
               LEFT JOIN acl_service.history_head_floors f USING(principal)
               WHERE a.principal=:principal"""
        ).one_or_none()
        if record is None:
            return None
        rows = self._execute(
            """SELECT revision, entry FROM acl_service.history_entries
               WHERE principal=:principal ORDER BY revision"""
        )
        entries = []
        for revision, entry in rows:
            if revision != len(entries) + 1:
                raise NetworkHistoryUnavailable("Incomplete stored network history")
            entries.append(bytes(entry))
        snapshot = HistorySnapshot(self.principal, bytes(record.genesis), tuple(entries))
        if record.head != snapshot.revision or not record.head_id:
            raise NetworkHistoryUnavailable("Network head differs from stored history")
        floor = {"headSeq": record.head, "headId": record.head_id}
        return NetworkJournal(self.principal, record.founder_key, json.loads(snapshot.genesis),
                              [json.loads(row) for row in snapshot.entries], floor)

    def enroll(self, genesis, founder, head_id):
        self._execute(
            """INSERT INTO acl_service.history_accounts (principal,genesis,founder_key)
               VALUES (:principal,:genesis,:founder)""", genesis=_encode(genesis), founder=founder,
        )
        self._execute(
            """INSERT INTO acl_service.history_head_floors (principal,head,head_id)
               VALUES (:principal,0,:head_id)""", head_id=head_id,
        )

    def append(self, entry, seq, head_id):
        self._execute(
            """INSERT INTO acl_service.history_entries (principal,revision,entry)
               VALUES (:principal,:seq,:entry)""", seq=seq, entry=_encode(entry),
        )
        updated = self._execute(
            """UPDATE acl_service.history_head_floors SET head=:seq,head_id=:head_id
               WHERE principal=:principal AND head=:previous""",
            seq=seq, head_id=head_id, previous=seq - 1,
        )
        if updated.rowcount != 1:
            raise NetworkHistoryUnavailable("Network head differs from stored history")


class NetworkHistoryStore:
    def __init__(self, engine):
        self.engine = engine

    @contextmanager
    def transaction(self, principal, *, write):
        with self.engine.begin() as db:
            db.exec_driver_sql("SET LOCAL lock_timeout = '3s'")
            lock = ("SELECT pg_advisory_xact_lock(hashtextextended(:scope,0))" if write else
                    "SELECT pg_advisory_xact_lock_shared(hashtextextended(:scope,0))")
            db.execute(text(lock), {"scope": "network-history:" + principal})
            yield NetworkJournalTransaction(db, principal)
