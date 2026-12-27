"""Owner/consumer cryptographic contract; runs only in CI."""
import hashlib
import json
import os
import time
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import history_admission
from delegation_source import DelegationSource
from statement_source import StatementSource, encoded
from history_admission import HistoryAdmission, EnrollmentGrant, AdmissionRejected
from acl_service.domain.history_store import HistoryConflict
from acl_service.infrastructure.sqlite_history_store import SqliteHistoryStore
from acl_service.infrastructure.initialize_ciphertext_freshness import initialize

class GraphContracts(unittest.TestCase):
    def test_media_identity_view_uses_the_same_complete_enrolled_history(self):
        f=self.f
        payload={'principal':f['genesis'],'now':f['now'],
            'trust':{k:f[k] for k in ('jwks','policy','pinnedIss')},
            'genesis':f['binding'],'entries':[],'peers':[],
            'mediaObject':self.rows['forum'].replace('forum_','media_',1)}
        def resolve():
            return subprocess.run(['node','verify.mjs'],input=json.dumps(payload).encode(),stdout=subprocess.PIPE)
        result=resolve()
        self.assertEqual(result.returncode,0)
        view=json.loads(result.stdout)
        self.assertEqual(view['owner'],f['genesis'])
        self.assertEqual(set(view['bindings']),{f['genesis']})
        self.assertEqual(view['bindings'][f['genesis']]['head'],0)
        self.assertTrue(view['bindings'][f['genesis']]['epub'])
        payload['peers']=[{'principal':'foreign','genesis':{},'entries':[],'frozen':True}]
        self.assertNotEqual(resolve().returncode,0)
        payload['peers']=[]; payload['mediaObject']='media_unknown_bad'
        self.assertNotEqual(resolve().returncode,0)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        path = Path(self.tmp.name) / 'ledger.db'
        f = json.loads(Path('fixture.json').read_bytes()); self.f = f
        self.store = SqliteHistoryStore(path)
        trust = {k:f[k] for k in ('jwks','policy','pinnedIss')}
        history = HistoryAdmission(self.store, grant_for=lambda p: EnrollmentGrant(p,'qualification','one-use-grant',f['now']+60),
                                   trust_at=lambda _:trust, clock=lambda:f['now'])
        history.enroll(f['genesis'], json.dumps(f['binding']).encode(), f['signature'])
        freshness = Path(self.tmp.name) / 'freshness.db'
        initialize(path, hashlib.sha256(path.read_bytes()).hexdigest(), freshness)
        self.store = SqliteHistoryStore(path, freshness_path=freshness, require_authority_checkpoint=True)
        self.source = StatementSource(self.store, '01234567-89ab-cdef-0123-456789abcdef', clock=lambda:f['now'])
        self.rows = json.loads(subprocess.check_output(['node','statement-fixture.mjs']))
        self.source.provision('test', self.rows['forum'], trust, f['now']+60, exclusive_grant=lambda *a: True)
        initial = self.source.read('test', f['now'])
        self.source.append('test', f['now'], initial['fence'], [self.rows['initial']], statement_only=False)

    def test_test_signup_only_enrolls_the_exact_fresh_wallet_key(self):
        scope = 'signup'
        at, tenant = self.f['now'], self.source.tenant
        generated = json.loads(subprocess.run(
            ['node', 'test-signup-fixture.mjs'],
            input=encoded({'at': at, 'tenant': tenant, 'scope': scope}),
            stdout=subprocess.PIPE, check=True,
        ).stdout)
        trust = {k: self.f[k] for k in ('jwks', 'policy', 'pinnedIss')}
        trust['jwks'] = {'keys': [*trust['jwks']['keys'], generated['jwk']]}
        for registered_scope in (scope, 'alternate'):
            self.source.provision(registered_scope, self.rows['forum'], trust, at + 60,
                                  exclusive_grant=lambda *args: True)
            # Exercise the PostgreSQL owner-chain document shape in disposable SQLite.
            with self.store._transaction(write=True) as db:
                held, doc = self.source._load(db, registered_scope, at)
                doc['rotationMode'] = 'owner-chain'
                changed = (held[0], held[1], encoded(doc))
                db.execute('UPDATE statement_scopes SET document=? WHERE scope=?', (changed[2], registered_scope))
                self.source._checkpoint(db, registered_scope, changed, write=True)
        sample = generated['first']
        body = sample['body']
        witness = lambda *_: sample['attest']
        old_fence = self.source.read(scope, at)['fence']
        for changes in ({'wallet': generated['other']['body']['wallet']},
                        {'principal': generated['other']['body']['principal']},
                        {'expiresAt': at}, {'nonce': 'a' * 64}, {'signature': 'a' * 86}):
            with self.subTest(changes=changes), self.assertRaises(AdmissionRejected):
                self.source.enroll_test_signup(scope, {**body, **changes}, witness, lambda: None)
        with self.assertRaises(AdmissionRejected):
            self.source.enroll_test_signup('alternate', body, witness, lambda: None)
        self.assertEqual(self.source.read(scope, at)['fence'], old_fence)
        self.assertIsNone(self.store.read(body['principal']))
        self.assertTrue(self.source.enroll_test_signup(scope, body, witness, lambda: None))
        current = self.source.read(scope, at)
        self.assertNotEqual(current['fence'], old_fence)
        self.assertIn(body['principal'], [entry['principal'] for entry in current['snapshot']['history']['accounts']])
        self.assertFalse(self.source.enroll_test_signup(scope, body, witness, lambda: None))
        with self.assertRaises(HistoryConflict):
            self.source.enroll_test_signup(scope, generated['replacement']['body'], witness, lambda: None)
        self.assertEqual(self.source.read(scope, at), current)

    def test_room_cannot_bootstrap_its_parent_ownership(self):
        at = self.f['now']
        trust = {k:self.f[k] for k in ('jwks','policy','pinnedIss')}
        self.source.provision('empty', self.rows['forum'], trust, at+60, exclusive_grant=lambda *a: True)
        held = self.source.read('empty', at)
        with self.assertRaises(AdmissionRejected):
            self.source.append('empty', at, held['fence'], self.rows['roomRows'])

    def test_squad_creation_and_snapshot_resolve_the_owner_in_one_process_each(self):
        fixture = json.loads(subprocess.check_output(['node', 'owner-statement-fixture.mjs']))
        rows = fixture['rows']
        principal = self.f['genesis']
        accounts = {principal: self.store.read(principal)}
        doc = dict(forum=fixture['forum'], rotationMode='owner-chain',
                   policy={key: self.f[key] for key in ('jwks', 'policy', 'pinnedIss')})
        expected = {'principal': principal, 'next': fixture['floor']}

        def verify(held, candidates, floors):
            return self.source._verify_statement_graph(
                accounts, dict(doc, rows=held), self.f['now'], candidates, not candidates,
                browser_resolution={'key': rows[0]['record']['nextKey'], 'floors': floors})

        with patch('history_admission.subprocess.run', wraps=subprocess.run) as run:
            created = verify([], rows, {})
            self.assertEqual(created['retainedRows'], rows)
            self.assertEqual(created['resolution'], expected)
            self.assertEqual(run.call_count, 1)
            snapshot = verify(rows, [], {principal: fixture['floor']})
            self.assertEqual(snapshot['resolution'], expected)
            self.assertEqual(run.call_count, 2)
        pool = history_admission._UnusedVerifiers()
        self.addCleanup(pool.close)
        with patch.dict(os.environ, S3RCH_TEST_SQUAD_CREATION='true'), \
                patch.object(history_admission, '_browser_verifiers', pool):
            start = time.perf_counter()
            self.assertEqual(verify([], rows, {}), created)
            cold = time.perf_counter() - start
            first, second = pool._idle
            # Simulate the gap between enrollment and the next evaluation.
            time.sleep(1)
            start = time.perf_counter()
            self.assertEqual(verify([], rows, {}), created)
            warm = time.perf_counter() - start
            self.assertEqual(first.poll(), 0)
            self.assertIsNone(second.poll())
            self.assertEqual(verify(rows, [], {principal: fixture['floor']}), snapshot)
            self.assertEqual(second.poll(), 0)
            self.assertEqual(len(pool._idle), 2)
            print(f"Signed Squad create verification cold={cold:.3f}s prepared={warm:.3f}s")
            with self.assertRaises(AdmissionRejected):
                pool.run(b"{}")
            self.assertEqual(len(pool._idle), 1)
            self.assertEqual(verify([], rows, {}), created)
            pool.close()
            self.assertEqual(pool._idle, [])
        stale = dict(fixture['floor'], headId='0' * 64)
        self.assertEqual(verify(rows, [], {principal: stale})['resolution'], {'conflict': True})
        rows[1]['record']['sig'] = 'invalid'
        with self.assertRaises(AdmissionRejected):
            verify([], rows, {})

    def test_owner_chain_initialization_with_real_signatures_across_clock_boundary(self):
        fixture = json.loads(subprocess.check_output(['node', 'owner-statement-fixture.mjs']))
        at = self.f['now']
        self.store.provisioned_statements = True
        trust = {key: self.f[key] for key in ('jwks', 'policy', 'pinnedIss')}
        args = ('owner-chain-initial', fixture['forum'], trust, at + 60, fixture['rows'])
        self.source.clock = lambda: at
        verify = self.source.verifier

        def crossing_clock_boundary(*args):
            result = verify(*args)
            self.source.clock = lambda: at + 2
            return result

        self.source.verifier = crossing_clock_boundary
        self.source.initialize_owner_chain(*args, exclusive_grant=lambda *_: True, create=True)
        with patch.object(self.source, 'verifier', side_effect=AssertionError):
            self.source.initialize_owner_chain(*args, exclusive_grant=lambda *_: True, create=False)
        with self.store._transaction(write=False) as db:
            stored, doc = self.source._load(db, args[0], at + 2)
        self.assertEqual(stored[0], 0)
        self.assertEqual(doc['rows'], fixture['rows'])

        expired_args = ('expired-owner-chain', fixture['forum'], trust, at + 1, fixture['rows'])
        self.source.clock = lambda: at
        with self.assertRaisesRegex(HistoryConflict, 'initialization expired'):
            self.source.initialize_owner_chain(*expired_args, exclusive_grant=lambda *_: True, create=True)
        with self.store._transaction(write=False) as db:
            with self.assertRaisesRegex(AdmissionRejected, 'not provisioned'):
                self.source._load(db, expired_args[0], at)

    def test_three_disposable_signups_share_a_reservation_and_resume_retirement(self):
        scope, at = 'disposable', self.f['now']
        fixture = {'id': 'a' * 64, 'until': at + 300}
        forum = self.rows['forum']
        generated = json.loads(subprocess.run(
            ['node', 'test-signup-fixture.mjs'],
            input=encoded({'at': at, 'tenant': self.source.tenant, 'scope': scope,
                           'fixture': fixture, 'forum': forum}),
            stdout=subprocess.PIPE, check=True,
        ).stdout)
        trust = {key: self.f[key] for key in ('jwks', 'policy', 'pinnedIss')}
        trust['jwks'] = {'keys': [*trust['jwks']['keys'], generated['jwk']]}
        self.source.provision(scope, forum, trust, at + 60, exclusive_grant=lambda *args: True)
        with self.store._transaction(write=True) as db:
            held, doc = self.source._load(db, scope, at)
            doc['rotationMode'] = 'owner-chain'
            self.source._save_scope(db, scope, held, doc)

        def enroll(name, body=None):
            sample = generated[name]
            return self.source.enroll_test_signup(scope, sample['body'] if body is None else body,
                                                  lambda *_: sample['attest'], lambda: None)

        with self.assertRaisesRegex(HistoryConflict, 'fixture is closed'):
            enroll('successor')
        self.assertEqual(self.source.control_squad_fixture(scope, {'action': 'pending'}, lambda: None), {'pending': None})
        self.assertEqual(self.source.control_squad_fixture(scope, fixture | {'action': 'reserve', 'run': '123'},
                                                          lambda: None), {'reserved': True})
        self.assertEqual(self.source.control_squad_fixture(scope, {'action': 'pending'}, lambda: None),
                         {'pending': fixture | {'run': '123'}})
        body = generated['first']['body']
        with self.assertRaises(AdmissionRejected):
            enroll('first', {key: item for key, item in body.items() if key != 'fixture'})
        for name in ('first', 'other'):
            self.assertTrue(enroll(name))
            self.assertFalse(enroll(name))
        with self.assertRaisesRegex(HistoryConflict, 'role already bound'):
            enroll('replacement')

        for name in ('duplicatePrincipal', 'duplicateWallet'):
            with self.subTest(name=name), self.assertRaisesRegex(HistoryConflict, 'signup already bound'):
                enroll(name)
        successor_body = generated['successor']['body']
        for role in ('agent', 'extra-agent'):
            with self.subTest(role=role), self.assertRaises(AdmissionRejected):
                enroll('successor', successor_body | {'fixture': fixture | {'role': role}})
        self.assertTrue(enroll('successor'))
        self.assertFalse(enroll('successor'))
        with self.assertRaisesRegex(HistoryConflict, 'role already bound'):
            enroll('successorReplacement')

        participants = {generated[name]['body']['principal'] for name in ('first', 'other', 'successor')}
        for principal in participants:
            self.assertIsNone(self.store.read(principal))
        current = self.source.read(scope, at)
        self.assertEqual({row['principal'] for row in current['snapshot']['history']['accounts']},
                         participants | {self.f['genesis']})

        forums = [generated['baseForumRow'], generated['fixtureForumRow']]
        self.assertTrue(self.source.append(scope, at, current['fence'], forums, statement_only=False))
        # Exercise the protected forum journal against the same disposable store.
        with patch.object(self.store, 'provisioned_statements', True, create=True), patch.object(
                self.store, 'tenant', self.source.tenant, create=True):
            delegations = DelegationSource(self.store, self.source.tenant, clock=lambda: at,
                                           audience='https://test.s3r.ch')
        grants = [generated[name] for name in ('firstGrant', 'successorGrant', 'successorRevocation', 'ordinaryGrant')]
        fence = delegations.read(scope, at)['fence']
        self.assertTrue(delegations.append(scope, at, fence, grants))
        self.assertEqual(delegations.read(scope, at)['snapshot']['rows'], grants)

        retire = fixture | {'action': 'retire'}
        self.assertEqual(self.source.retire_squad_fixture(scope, retire, lambda: None), {'state': 'settling'})
        with self.assertRaisesRegex(HistoryConflict, 'fixture is closed'):
            enroll('successor')
        self.assertEqual(delegations.read(scope, at)['snapshot']['rows'], [generated['ordinaryGrant']])

        settled = at + 11
        reopened = StatementSource(self.store, self.source.tenant, clock=lambda: settled)
        self.assertEqual(reopened.retire_squad_fixture(scope, retire, lambda: None),
                         {'state': 'retiring', 'owner': body['principal'], 'forums': [forums[1]['soul']]})
        self.assertEqual(reopened.retire_squad_fixture(scope, fixture | {'action': 'finish'}, lambda: None),
                         {'state': 'closed'})
        self.assertEqual(reopened.retire_squad_fixture(scope, retire, lambda: None), {'state': 'closed'})
        with self.assertRaisesRegex(HistoryConflict, 'fixture is closed'), patch.object(
                self.source, 'clock', return_value=settled):
            enroll('successor')
        current = reopened.read(scope, settled)['snapshot']
        self.assertEqual({row['principal'] for row in current['history']['accounts']}, {self.f['genesis']})
        self.assertEqual(current['rows'], [forums[0]])

    def test_signed_room_owner_and_grants_share_the_protected_fence(self):
        at = self.f['now']
        held = self.source.read('test', at)
        self.source.append('test', at, held['fence'], self.rows['roomRows'])
        current = self.source.read('test', at)
        self.assertEqual(len(current['snapshot']['rows']), 4)
        self.source.append('test', at, current['fence'], self.rows['roomRows'])
        self.assertEqual(self.source.read('test', at)['fence'], current['fence'])
        forged = json.loads(json.dumps(self.rows['roomRows']))
        forged[0]['record']['sig'] = 'bad'
        with self.assertRaises(AdmissionRejected):
            self.source.append('test', at, current['fence'], forged)

    def test_forum_commit_only_accepts_the_current_signers_exact_attestation(self):
        at = self.f['now']
        original = self.source.read('test', at)
        update = self.rows['forumUpdate']
        accepted = []
        for change in ({'status': 'failed'}, {'assignmentId': '01234567-89ab-cdef-0123-456789abcdea'},
                       {'signature': 'SEA-changed'}):
            with self.assertRaises(AdmissionRejected):
                self.source.append_forum_update('test', at, original['fence'], self.rows['rows'],
                                                {**update, **change}, authorize_commit=accepted.append)
        self.assertEqual(accepted, [])
        self.assertEqual(self.source.read('test', at), original)
        self.assertTrue(self.source.append_forum_update('test', at, original['fence'], self.rows['rows'],
                                                       update, authorize_commit=accepted.append))
        self.assertEqual(accepted, [update])

    def test_signed_statement_roundtrip(self):
        held = self.source.read('test', self.f['now'])
        self.source.append('test', self.f['now'], held['fence'], self.rows['rows'])
        current = self.source.read('test', self.f['now'])
        self.assertEqual(len(current['snapshot']['rows']), 3)
        self.assertEqual(current['snapshot']['history']['accounts'][0]['principal'], self.f['genesis'])
        self.assertNotEqual(held['fence'], current['fence'])

    def test_forgery_wrong_soul_and_nonstatement_refused(self):
        for mutate in [lambda row: row['record'].update(sig='bad'), lambda row: row.update(soul='wrong')]:
            row = json.loads(json.dumps(self.rows['rows'][0])); mutate(row)
            with self.assertRaises(AdmissionRejected):
                self.source.append('test', self.f['now'], self.source.read('test', self.f['now'])['fence'], [row])
        with self.assertRaises(AdmissionRejected):
            self.source.append('test', self.f['now'], self.source.read('test', self.f['now'])['fence'], [self.rows['initial']])

    def test_exact_retries_are_idempotent_but_forged_duplicates_deny(self):
        at = self.f['now']
        held = self.source.read('test', at)
        self.source.append('test', at, held['fence'], self.rows['rows'] * 2)
        held = self.source.read('test', at)
        self.assertEqual(len(held['snapshot']['rows']), 3)
        self.source.append('test', at, held['fence'], self.rows['rows'])
        self.assertEqual(self.source.read('test', at)['fence'], held['fence'])
        forged = json.loads(json.dumps(self.rows['rows'][0])); forged['record']['sig'] = 'bad'
        with self.assertRaises(AdmissionRejected): self.source.append('test', at, held['fence'], [forged])

    def test_retained_writer_quota_is_enforced_inside_source_transaction(self):
        at = self.f['now']
        for rows in (self.rows['quotaRows'][:64], self.rows['quotaRows'][64:128]):
            held = self.source.read('test', at)
            self.source.append('test', at, held['fence'], rows, statement_only=False)
        held = self.source.read('test', at)
        with self.assertRaises(AdmissionRejected):
            self.source.append('test', at, held['fence'], self.rows['quotaRows'][128:])
        self.assertEqual(self.source.read('test', at)['fence'], held['fence'])
        self.source.append('test', at, held['fence'], self.rows['quotaRows'][:1])
        self.assertEqual(self.source.read('test', at)['fence'], held['fence'])

    def test_full_identity_history_still_allows_graph_reads(self):
        f = self.f
        payload = {'principal': f['genesis'], 'now': f['now'],
            'trust': {k:f[k] for k in ('jwks','policy','pinnedIss')},
            'genesis': f['binding'], 'entries': [f['wallet']] * self.rows['maxHistory'], 'peers': [],
            'graph': {'forum':self.rows['forum'], 'rows':[], 'candidates':[], 'statementOnly':False}}
        result = subprocess.run(['node','verify.mjs'], input=json.dumps(payload).encode(), stdout=subprocess.PIPE)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)['snapshot']['history']['completeThrough'], f['now'])
        del payload['graph']; payload['record'] = f['wallet']
        self.assertNotEqual(subprocess.run(['node','verify.mjs'], input=json.dumps(payload).encode(), stdout=subprocess.PIPE).returncode, 0)


class PreparedVerifierTests(unittest.TestCase):
    def test_claims_use_fresh_input_and_other_operations_stay_cold(self):
        admission = HistoryAdmission(None, grant_for=lambda _: None, trust_at=lambda _: {})
        with patch.dict(os.environ, S3RCH_TEST_SQUAD_CREATION='true'), \
                patch.object(history_admission, '_browser_verifiers') as pool, \
                patch.object(subprocess, 'run', return_value=Mock(returncode=0)) as cold:
            admission._run_verifier('owner', 123, credentialClaims=True, credentialLookup={})
            self.assertEqual(json.loads(pool.run.call_args.args[0])['now'], 123)
            admission._run_verifier('owner', 124, graph={})
            os.environ['S3RCH_TEST_SQUAD_CREATION'] = 'false'
            admission._run_verifier('owner', 125, credentialClaims=True)
            self.assertEqual(cold.call_count, 2)
            pool.run.assert_called_once()

    def test_timeout_kills_and_reaps_without_replaying(self):
        pool = history_admission._UnusedVerifiers()
        child = Mock()
        child.communicate.side_effect = subprocess.TimeoutExpired('node', 10)
        with patch.object(pool, '_take') as take:
            take.return_value.__enter__.return_value = child
            with self.assertRaises(subprocess.TimeoutExpired):
                pool.run(b'{}')
            take.assert_called_once()
        child.kill.assert_called_once()
        child.wait.assert_called_once()

    def test_dead_spare_and_failed_refill_do_not_reuse_or_replay(self):
        pool = history_admission._UnusedVerifiers()
        dead = Mock()
        dead.poll.return_value = 1
        pool._idle.append(dead)
        with patch.object(pool, '_spawn', side_effect=OSError):
            pool._fill()
            with self.assertRaises(OSError):
                pool._take()
        dead.stdin.close.assert_called_once()
        dead.stdout.close.assert_called_once()


if __name__ == '__main__': unittest.main()
