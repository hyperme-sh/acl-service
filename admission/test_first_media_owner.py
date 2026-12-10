"""First-owner admission contracts, including native signatures, run in CI only."""
from dataclasses import replace
import json
from pathlib import Path
import subprocess
from unittest import TestCase
from unittest.mock import Mock, patch

from first_media_owner import FirstMediaOwnerGrant, DECLARED_WALLET, admit_first_media_owner
from history_admission import AdmissionRejected


class FirstOwnerTests(TestCase):
    def setUp(self):
        self.f=json.loads(Path(__file__).with_name('fixture.json').read_bytes())
        self.now=self.f['now'];self.principal=self.f['genesis']
        self.grant=FirstMediaOwnerGrant('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002',self.principal,'a'*64,self.now+60)
        self.store=Mock(tenant=self.grant.tenant,source=self.grant.source)
        self.resolve=Mock(return_value=self.principal)
        self.store.enroll_first_media_owner.side_effect=lambda *a,**kw:kw['before_commit']()
        self.genesis=json.dumps(self.f['binding']).encode()
        self.signature=json.loads(subprocess.check_output(['node',Path(__file__).with_name('first-owner-fixture.mjs')],input=json.dumps({'authority':self.grant.authority,'nonce':self.grant.nonce,'expires_at':self.grant.expires_at}).encode()))

    def admit(self,grant=None,**kwargs):
        return admit_first_media_owner(self.store,grant or self.grant,self.genesis,kwargs.pop('signature',self.signature),
            resolve_owner=self.resolve,trust_at=lambda _: {k:self.f[k] for k in ('policy','jwks','pinnedIss')},clock=lambda:self.now,**kwargs)

    def test_existing_key_signs_source_bound_first_admission(self):
        self.admit()
        self.store.enroll_first_media_owner.assert_called_once()
        self.assertEqual(self.store.enroll_first_media_owner.call_args.args,(self.principal,self.genesis))
        self.resolve.assert_called_with(DECLARED_WALLET,self.grant.tenant)
        self.assertEqual(self.resolve.call_count,3)

    def test_missing_ambiguous_or_changed_resolution_never_commits(self):
        for value in (None,[],[self.principal],self.principal+'x'):
            self.resolve.return_value=value
            with self.assertRaises(AdmissionRejected):self.admit()
        self.store.enroll_first_media_owner.assert_not_called()
        self.resolve.side_effect=[self.principal,self.principal,None]
        with self.assertRaises(AdmissionRejected):self.admit()

    def test_native_signature_and_scope_binding(self):
        for changes in ({'nonce':'b'*64},{'expires_at':self.now+59}):
            with self.assertRaises(AdmissionRejected):self.admit(replace(self.grant,**changes))
        with self.assertRaises(AdmissionRejected):self.admit(signature='bad')
        self.store.enroll_first_media_owner.assert_not_called()

    def test_resolver_elapsed_time_is_checked_after_resolution(self):
        initial=self.now
        for after in (initial-1,self.grant.expires_at):
            self.now=initial
            def resolve(*args):self.now=after;return self.principal
            self.resolve.side_effect=resolve
            with self.assertRaises(AdmissionRejected):self.admit()
        self.store.enroll_first_media_owner.assert_not_called()

    def test_invalid_grants_expiry_and_clock_regression(self):
        for grant in [object(),replace(self.grant,tenant='bad'),replace(self.grant,source='00000000-0000-0000-0000-000000000003'),
            replace(self.grant,principal='bad'),replace(self.grant,nonce='bad'),replace(self.grant,expires_at=True),
            replace(self.grant,expires_at=self.now),replace(self.grant,expires_at=self.now+61)]:
            with self.assertRaises(AdmissionRejected):self.admit(grant)
        with patch('first_media_owner.HistoryAdmission._verify',return_value=b'fork'):
            with self.assertRaises(AdmissionRejected):self.admit()
        def expired(*args,**kwargs):self.now=self.grant.expires_at;return b'accepted'
        with patch('first_media_owner.HistoryAdmission._verify',side_effect=expired):
            with self.assertRaises(AdmissionRejected):self.admit()
        self.store.enroll_first_media_owner.assert_not_called()


class FixtureOwnerTests(TestCase):
    def setUp(self):
        from media_fixture_owner import SOURCE, TENANT, TestMediaOwnerGrant
        self.principal = 'A' * 64 + '.' + 'B' * 64
        self.operator = 'C' * 64 + '.' + 'D' * 64
        self.grant = TestMediaOwnerGrant(self.principal, '0x' + 'e' * 40, 'a' * 64, 140)
        self.store = Mock(tenant=TENANT, source=SOURCE)
        self.resolve = Mock(return_value=(self.grant, self.operator))
        self.genesis = b'{"kind":"genesis"}'
        self.store.enroll_media_fixture.side_effect = lambda *a, **kw: kw['before_commit']() is None

    def admit(self, grant=None, contacts_principal=None):
        from media_fixture_owner import admit_test_media_owner
        return admit_test_media_owner(self.store, grant or self.grant, self.genesis, 'native-signature',
                                      resolve=self.resolve, trust_at=Mock(), contacts_principal=contacts_principal, clock=lambda: 100)

    def test_exact_fixture_grant_is_checked_through_commit(self):
        with patch('media_fixture_owner.HistoryAdmission._verify', return_value=b'accepted') as verify:
            self.assertTrue(self.admit())
        self.assertEqual(self.store.enroll_media_fixture.call_args.args,
                         (self.operator, self.principal, self.genesis))
        self.assertEqual(verify.call_args.kwargs['grant']['authority'], self.grant.authority)
        self.assertEqual(self.resolve.call_count, 3)

    def test_operator_foreign_source_or_changed_grant_refuses(self):
        with patch('media_fixture_owner.HistoryAdmission._verify', return_value=b'accepted'):
            for changed in (replace(self.grant, wallet=DECLARED_WALLET),
                            replace(self.grant, principal=self.operator)):
                with self.assertRaises(AdmissionRejected):
                    self.admit(changed)
            original_source = self.store.source
            self.store.source = '00000000-0000-0000-0000-000000000001'
            with self.assertRaises(AdmissionRejected):
                self.admit()
            self.store.source = original_source
            self.store.enroll_media_fixture.assert_not_called()
            self.resolve.side_effect = [(self.grant, self.operator), (self.grant, self.operator), None]
            with self.assertRaises(AdmissionRejected):
                self.admit()

    def test_changed_native_signature_never_reaches_the_store(self):
        with patch('media_fixture_owner.HistoryAdmission._verify', return_value=b'fork'):
            with self.assertRaises(AdmissionRejected):
                self.admit()
        self.store.enroll_media_fixture.assert_not_called()

    def test_initial_fixture_uses_exact_initial_native_scope(self):
        grant = replace(self.grant, initial=True)
        self.resolve.return_value = (grant, None)
        self.store.enroll_first_media_owner.side_effect = lambda *a, **kw: kw['before_commit']() is None
        with patch('media_fixture_owner.HistoryAdmission._verify', return_value=b'accepted') as verify:
            self.assertTrue(self.admit(grant))
        self.assertTrue(self.store.enroll_first_media_owner.call_args.kwargs['allow_exact_retry'])
        self.assertEqual(self.store.enroll_first_media_owner.call_args.args, (self.principal, self.genesis))
        self.assertEqual(verify.call_args.kwargs['grant']['authority'], self.grant.authority + ':initial')
        self.assertEqual(self.resolve.call_count, 3)
        self.store.enroll_media_fixture.assert_not_called()

    def test_initial_fixture_uses_the_configured_p384_contacts_principal(self):
        grant = replace(self.grant, initial=True)
        self.resolve.return_value = (grant, None)
        self.store.enroll_first_media_owner.return_value = False
        with patch('media_fixture_owner.HistoryAdmission._verify', return_value=b'accepted'):
            self.assertFalse(self.admit(grant, contacts_principal=self.operator))
            with self.assertRaises(AdmissionRejected):
                self.admit(grant, contacts_principal='A' * 43 + '.' + 'B' * 43)
        self.assertEqual(self.store.enroll_first_media_owner.call_count, 1)
        self.assertEqual(self.store.enroll_first_media_owner.call_args.kwargs['contacts_principal'], self.operator)


    def test_initial_fixture_refuses_operator_or_changed_mode(self):
        grant = replace(self.grant, initial=True)
        with patch('media_fixture_owner.HistoryAdmission._verify', return_value=b'accepted'):
            for resolved in ((grant, self.operator), (self.grant, None)):
                self.resolve.return_value = resolved
                with self.assertRaises(AdmissionRejected):
                    self.admit(grant)
        self.store.enroll_first_media_owner.assert_not_called()
