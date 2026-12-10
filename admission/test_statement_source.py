"""Transaction units; the cryptographic subprocess is stubbed."""
from contextlib import contextmanager
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import uuid4
from statement_source import StatementSource
from acl_service.infrastructure.authority_checkpoint import authority_digest
from acl_service.infrastructure.sqlite_history_store import SqliteHistoryStore
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
TENANT = '01234567-89ab-cdef-0123-456789abcdef'

class StatementUnits(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.store = SqliteHistoryStore(Path(self.tmp.name) / 'history.db')
        self.store.enroll('owner', b'{}'); self.now = 100
        self.hook = lambda: None
        def verify(accounts, doc, at, rows, only, update=None):
            self.hook()
            return {'heads': {'owner': 0}, 'snapshot': {'completeThrough': at,
                'history': {'completeThrough': at, 'accounts': [], 'links': []}, 'rows': doc['rows'] + rows}}
        self.verify = verify
        self.source = StatementSource(self.store, TENANT, clock=lambda: self.now, verifier=verify)
        self.source.provision('forum', 'forum-owner', {}, 200, exclusive_grant=lambda *a: True)

    def test_append_reopen_and_stale_fence(self):
        first = self.source.read('forum', 100)
        self.assertTrue(self.source.append('forum', 100, first['fence'], [{'signed': 'one'}]))
        with self.assertRaises(HistoryConflict): self.source.append('forum', 100, first['fence'], [{}])
        reopened = StatementSource(self.store, TENANT, clock=lambda: self.now, verifier=self.verify)
        self.assertEqual(reopened.read('forum', 100)['snapshot']['rows'], [{'signed': 'one'}])

    def test_authority_digest_preserves_existing_checkpoints_in_one_query(self):
        store = SqliteHistoryStore(Path(self.tmp.name) / 'digest.db')
        with store._transaction(write=True) as db:
            cases = [
                ([], '4f5c57c44ad791c067464ad7c3b5c31d5731894ed39a59d709f695c689ef92a2'),
                ([
                    ("INSERT INTO history_accounts VALUES (?, ?)", ('z', b'z')),
                    ("INSERT INTO history_accounts VALUES (?, ?)", ('a', b'a\x00')),
                ], 'f25b8e182debd7fc6a4c27b3fe63e47843e5390c3ba8953bae932ec7bcd74e9d'),
                ([
                    ("INSERT INTO history_entries VALUES (?, ?, ?)", ('z', 11, b'late')),
                    ("INSERT INTO history_entries VALUES (?, ?, ?)", ('z', 2, b'early')),
                    ("INSERT INTO history_head_floors VALUES (?, ?)", ('z', 101)),
                    ("INSERT INTO history_head_floors VALUES (?, ?)", ('a', 0)),
                ], 'a4db44b3cc10f03558043175166e4cd4e00b7b424a42ca0b678812a6ef88f547'),
            ]
            for inserts, expected in cases:
                for sql, arguments in inserts:
                    db.execute(sql, arguments)
                queries = []
                db.set_trace_callback(queries.append)
                try:
                    self.assertEqual(authority_digest(db).hex(), expected)
                finally:
                    db.set_trace_callback(None)
                self.assertEqual(len(queries), 1)

    def test_reads_all_account_histories_in_three_queries_in_revision_order(self):
        self.store.enroll('another-owner', b'{}')
        self.store.append('owner', 0, b'{"kind":"revoke","issuedAt":1}')
        self.store.append('owner', 1, b'{"kind":"revoke","issuedAt":2}')
        with self.store._transaction(write=False) as db:
            queries = []
            db.set_trace_callback(queries.append)
            accounts = self.source._accounts(db)
            db.set_trace_callback(None)
        self.assertEqual(list(accounts), ['another-owner', 'owner'])
        self.assertEqual(accounts['another-owner'].entries, ())
        self.assertEqual(accounts['owner'].entries, (
            b'{"kind":"revoke","issuedAt":1}', b'{"kind":"revoke","issuedAt":2}',
        ))
        self.assertEqual(len(queries), 3)

    def test_snapshot_expiration_at_commit_rolls_back_floor_observation(self):
        calls = 0

        def cross_evaluation_second():
            nonlocal calls
            calls += 1
            if calls == 2:
                self.now = 101

        with self.assertRaisesRegex(HistoryConflict, 'statement evaluation expired'):
            self.source.read('forum', 100, cross_evaluation_second)
        with self.store._transaction(write=False) as db:
            self.assertIsNone(db.execute('SELECT head FROM history_head_floors').fetchone())

    def test_owner_chain_snapshot_reuses_verified_fence_and_checks_commit_time(self):
        row = (7, b'nonce', b'complete statement document')
        doc = {"rotationMode": "owner-chain"}
        digest = hashlib.sha256(b'protected authority').digest()
        db = Mock(authority_revision=digest)
        commit = Mock()

        @contextmanager
        def transaction(*, write, read_snapshot, before_commit):
            self.assertFalse(write)
            self.assertTrue(read_snapshot)
            yield db
            commit()
            before_commit()

        self.source.store = Mock(_transaction=transaction)
        self.source._load = Mock(return_value=(row, doc))
        self.source._scope_accounts = Mock(return_value={})
        self.source.verifier = Mock(return_value={'snapshot': {'completeThrough': 100}, 'heads': {}})
        with patch('statement_source.authority_digest', return_value=digest):
            expected = self.source._fence(db, 'forum', row, 100)
        self.assertEqual(self.source.read('forum', 100, owner_chain=True)['fence'], expected)
        db.execute.assert_not_called()
        commit.side_effect = lambda: setattr(self, 'now', 101)
        with self.assertRaisesRegex(HistoryConflict, 'statement evaluation expired'):
            self.source.read('forum', 100, owner_chain=True)
        self.source.verifier.assert_called_with({}, doc, 100, [], False)

    def test_statement_scope_startup_is_read_only_and_checks_the_bound_forum(self):
        self.source.check_scope('forum', forum='forum-owner')
        with self.assertRaisesRegex(AdmissionRejected, 'forum differs'):
            self.source.check_scope('forum', forum='another-forum')
        with self.assertRaisesRegex(AdmissionRejected, 'source not provisioned'):
            self.source.check_scope('missing')
        already_provisioned = Mock(tenant=TENANT, require_authority_checkpoint=True, provisioned_statements=True)
        source = StatementSource(already_provisioned, TENANT)
        already_provisioned._transaction.assert_not_called()
        self.assertTrue(source.production_ready)
        with self.assertRaisesRegex(AdmissionRejected, 'another tenant'):
            StatementSource(already_provisioned, str(uuid4()))

    def test_signup_actor_is_bound_to_the_exact_run_and_generation(self):
        owner = {"run": "100-1-s3rch-device-transfer", "generation": "a" * 64}
        doc = {"rotationMode": "owner-chain", "testSignupRun": {"owner": owner, "principals": ["owner"]}}
        self.source._load = Mock(return_value=(None, doc))
        self.assertTrue(self.source.test_signup_actor("forum", "owner", owner, lambda: None))
        self.assertFalse(self.source.test_signup_actor("forum", "missing", owner, lambda: None))
        self.assertFalse(self.source.test_signup_actor("forum", "owner", {**owner, "generation": "b" * 64}, lambda: None))
        self.assertFalse(self.source.test_signup_actor("forum", "owner", {**owner, "run": "100-2-s3rch-device-transfer"}, lambda: None))
        doc['rows'] = [{'kind': 'owner-rotate', 'record': {'principal': 'owner'}}]
        with self.assertRaisesRegex(AdmissionRejected, 'fresh actor history changed'):
            self.source.test_signup_actor("forum", "owner", owner, lambda: None)

    def test_retire_only_expired_unmodified_run_actors(self):
        previous = {'expiresAt': 100, 'principals': ['fixture']}
        doc = {'testSignups': {'fixture-wallet': 'fixture', 'ordinary-wallet': 'owner'}}
        db = Mock()
        with self.assertRaises(HistoryConflict):
            self.source._retire_test_signup_run(db, doc, previous, 99)
        db.execute.assert_not_called()

        result = db.execute.return_value
        result.fetchone.return_value = None
        empty = hashlib.sha256(b'').digest()
        result.fetchall.return_value = [('recovery', 0, empty), ('wraps', 0, empty)]
        result.rowcount = 1
        self.source._retire_test_signup_run(db, doc, previous, 100)
        self.assertEqual(doc['testSignups'], {'ordinary-wallet': 'owner'})
        deletions = [call.args[1] for call in db.execute.call_args_list if call.args[0].startswith('DELETE ')]
        self.assertEqual(deletions, [('fixture',)] * 3)

    def test_identity_change_invalidates_fence(self):
        fence = self.source.read('forum', 100)['fence']
        self.store.append('owner', 0, b'{"kind":"revoke"}')
        with self.assertRaises(HistoryConflict): self.source.append('forum', 100, fence, [{}])

    def test_policy_change_invalidates_fence(self):
        fence = self.source.read('forum', 100)['fence']
        self.source.replace_policy('forum', 0, {'new': True}, 300, authorize=lambda *a: True)
        with self.assertRaises(HistoryConflict): self.source.append('forum', 100, fence, [{}])

    def test_expiry_inside_commit_rolls_back(self):
        fence = self.source.read('forum', 100)['fence']; calls = 0
        def cancel():
            nonlocal calls
            calls += 1
            if calls == 2: raise HistoryConflict('cancelled at commit')
        with self.assertRaises(HistoryConflict): self.source.append('forum', 100, fence, [{}], cancel)
        self.assertEqual(self.source.read('forum', 100)['snapshot']['rows'], [])
        self.hook = lambda: setattr(self, 'now', 101)
        with self.assertRaises(HistoryConflict): self.source.append('forum', 100, fence, [{}])
        self.hook = lambda: None
        self.assertEqual(self.source.read('forum', 101)['snapshot']['rows'], [])

    def test_tenant_scope_grant_and_time_boundaries(self):
        with self.assertRaises(AdmissionRejected): StatementSource(self.store, '01234567-89ab-cdef-0123-456789abcdee', verifier=self.verify)
        with self.assertRaises(AdmissionRejected): self.source.read('foreign', 100)
        with self.assertRaises(HistoryConflict): self.source.read('forum', 99)
        with self.assertRaises(AdmissionRejected): self.source.provision('second', 'forum-owner', {}, 200, exclusive_grant=lambda *a: False)
        self.now = 200
        with self.assertRaises(AdmissionRejected): self.source.read('forum', 200)

    def test_capacity_preserves_retained_rows(self):
        fence = self.source.read('forum', 100)['fence']
        for rows in [[], [{}] * 66, [{'huge': 'x' * 65536}]]:
            with self.assertRaises(AdmissionRejected): self.source.append('forum', 100, fence, rows)
        with self.assertRaises(HistoryConflict): self.source.append('forum', 100, '0' * 64, [{}])
        for i in range(16):
            fence = self.source.read('forum', 100)['fence']; self.source.append('forum', 100, fence, [{}] * 64)
        fence = self.source.read('forum', 100)['fence']
        with self.assertRaises(AdmissionRejected): self.source.append('forum', 100, fence, [{}])
        self.assertEqual(len(self.source.read('forum', 100)['snapshot']['rows']), 1024)

    def test_independent_checkpoint_rejects_graph_rollback(self):
        import hashlib
        from acl_service.infrastructure.initialize_ciphertext_freshness import initialize
        path = Path(self.tmp.name) / 'protected.db'
        store = SqliteHistoryStore(path); store.enroll('owner', b'{}')
        anchor = Path(self.tmp.name) / 'freshness.db'
        initialize(path, hashlib.sha256(path.read_bytes()).hexdigest(), anchor)
        store = SqliteHistoryStore(path, freshness_path=anchor, require_authority_checkpoint=True)
        source = StatementSource(store, TENANT, clock=lambda: self.now, verifier=self.verify)
        source.provision('forum', 'forum-owner', {}, 200, exclusive_grant=lambda *a: True)
        read = source.read('forum', 100); backup = path.read_bytes()
        source.append('forum', 100, read['fence'], [{}])
        path.write_bytes(backup)
        with self.assertRaises(AdmissionRejected): source.read('forum', 100)

    def test_provision_rechecks_grant_and_policy_commit_rechecks_authorization(self):
        calls = 0
        def grant(*args):
            nonlocal calls
            calls += 1
            return calls == 1
        with self.assertRaises(AdmissionRejected): self.source.provision('new', 'forum-owner', {}, 200, exclusive_grant=grant)
        with self.assertRaises(AdmissionRejected): self.source.read('new', 100)
        calls = 0
        with self.assertRaises(AdmissionRejected): self.source.replace_policy('forum', 0, {}, 300, authorize=grant)
        self.now = 200
        with self.assertRaises(AdmissionRejected): self.source.read('forum', 200)

    def test_fork_and_oversized_history_rejected_before_verifier(self):
        from history_admission import FORK_PREFIX
        self.store.append('owner', 0, FORK_PREFIX + b'fork')
        with self.assertRaises(AdmissionRejected): self.source.read('forum', 100)
        other = SqliteHistoryStore(Path(self.tmp.name) / 'large.db')
        other.enroll('owner', b'x' * (4*1024*1024 + 1))
        source = StatementSource(other, TENANT, clock=lambda:100, verifier=self.verify)
        with self.assertRaises(AdmissionRejected): source.provision('large', 'forum', {}, 200, exclusive_grant=lambda *a:True)
        empty = StatementSource(SqliteHistoryStore(Path(self.tmp.name) / 'empty.db'), TENANT, clock=lambda:100, verifier=self.verify)
        with self.assertRaises(AdmissionRejected): empty.provision('empty', 'forum', {}, 200, exclusive_grant=lambda *a:True)

    def test_provision_and_policy_boundaries(self):
        grant = lambda *a:True
        for scope in ['', 'x'*129]:
            with self.assertRaises(AdmissionRejected): self.source.provision(scope, 'forum', {}, 200, exclusive_grant=grant)
        with self.assertRaises(HistoryConflict): self.source.provision('forum', 'forum', {}, 200, exclusive_grant=grant)
        with self.assertRaises(AdmissionRejected): self.source.provision('expired', 'forum', {}, 99, exclusive_grant=grant)
        with self.assertRaises(AdmissionRejected): self.source.replace_policy('forum', 0, {}, 99, authorize=grant)
        with self.assertRaises(HistoryConflict): self.source.replace_policy('forum', 9, {}, 200, authorize=grant)
        with self.assertRaises(AdmissionRejected): self.source.replace_policy('forum', 0, {'padding':'x'*(4*1024*1024)}, 200, authorize=grant)

    def test_subprocess_message_contains_only_service_selected_history_and_policy(self):
        import json
        from unittest.mock import patch
        from history_admission import HistoryAdmission
        self.source.verifier = self.source._verify
        result = {'heads':{'owner':0}, 'snapshot':{'completeThrough':100,'history':{},'rows':[]}}
        with patch.object(HistoryAdmission, '_run_verifier', return_value=json.dumps(result).encode()) as run:
            self.source.read('forum',100)
        self.assertEqual(run.call_args.args, ('owner',100))
        self.assertEqual(run.call_args.kwargs['genesis'], {})
        self.assertEqual(run.call_args.kwargs['peers'], [])
        self.assertEqual(run.call_args.kwargs['graph']['candidates'], [])
        self.assertFalse(run.call_args.kwargs['graph']['statementOnly'])


    def test_forum_update_commit_rechecks_delivery_and_deduplicates_exact_retry(self):
        statement = {'kind': 'object', 'record': {'object': 'stmt-fixture', 'owner': 'owner'}}
        update = {
            'tenant': TENANT, 'forumId': 'forum-owner', 'principal': 'owner',
            'botId': str(uuid4()), 'assignmentId': str(uuid4()), 'sessionId': str(uuid4()),
            'taskId': str(uuid4()), 'deliveryId': str(uuid4()), 'sequence': 1,
            'statementId': 'stmt-fixture', 'signature': 'SEA-fixture', 'status': 'completed', 'attestation': 'a' * 128,
        }
        calls = 0
        paused = True

        @contextmanager
        def hold(received):
            self.assertEqual(received['taskId'], update['taskId'])

            def current():
                nonlocal calls
                calls += 1
                if paused and calls > 1:
                    raise HistoryConflict('Plane paused at commit')
            yield current

        before = self.source.read('forum', 100)
        with self.assertRaises(HistoryConflict):
            self.source.append_forum_update('forum', 100, before['fence'], [statement], update,
                                            hold_delivery=hold)
        self.assertEqual(self.source.read('forum', 100), before)

        paused = False
        self.assertTrue(self.source.append_forum_update('forum', 100, before['fence'], [statement],
                                                       update, hold_delivery=hold))
        after = self.source.read('forum', 100)
        self.assertEqual(after['snapshot']['rows'], [statement])
        self.assertTrue(self.source.append_forum_update('forum', 100, after['fence'], [],
                                                       update, hold_delivery=hold))
        self.assertEqual(self.source.read('forum', 100), after)
        for changed in ({**update, 'signature': 'SEA-other'}, {**update, 'sequence': 2}):
            with self.assertRaises((HistoryConflict, AdmissionRejected)):
                self.source.append_forum_update('forum', 100, after['fence'], [], changed,
                                                hold_delivery=hold)
        with self.assertRaises(HistoryConflict):
            self.source.append_forum_update('forum', 100, after['fence'], [statement], update,
                                            hold_delivery=hold)


    def test_remote_decision_runs_at_commit_and_failure_rolls_back(self):
        update = {
            'tenant': TENANT, 'forumId': 'forum-owner', 'principal': 'owner',
            'botId': str(uuid4()), 'assignmentId': str(uuid4()), 'sessionId': str(uuid4()),
            'taskId': str(uuid4()), 'deliveryId': str(uuid4()), 'sequence': 1,
            'statementId': 'stmt-fixture', 'signature': 'SEA-fixture', 'status': 'completed', 'attestation': 'a' * 128,
        }
        rows = [{'kind': 'object', 'record': {'object': update['statementId'], 'owner': 'owner'}}]
        prior = self.source.read('forum', 100)
        ordering = []
        self.hook = lambda: ordering.append('acl')
        def refuse(proof):
            self.assertEqual(proof, update)
            ordering.append('plane')
            raise AdmissionRejected('paused before decision')
        with self.assertRaises(AdmissionRejected):
            self.source.append_forum_update('forum', 100, prior['fence'], rows, update,
                                            authorize_commit=refuse)
        self.assertEqual(ordering, ['acl', 'plane'])
        self.assertEqual(self.source.read('forum', 100), prior)
        self.source.append_forum_update('forum', 100, prior['fence'], rows, update,
                                        authorize_commit=lambda _: ordering.append('accepted'))
        self.assertEqual(self.source.read('forum', 100)['snapshot']['rows'], rows)


if __name__ == '__main__':
    unittest.main()
