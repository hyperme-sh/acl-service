"""Isolated configuration units: no database, HTTP or verifier operations."""
import io
import json
from types import SimpleNamespace
from pathlib import Path
import tempfile
import sys
from uuid import UUID
import unittest
from unittest.mock import Mock, patch
from acl_service.infrastructure.statement_bindings import (
    CONFIG_NAME, MAX_CONFIG_BYTES, _private_file, _source, BindingSettings, load_statement_bindings, parse_settings,
)

TENANT = 'a5ed86d0-cb50-4404-a5ac-410aab086a82'


def row(**changes):
    return dict(tenant=TENANT, subject='s3rch-service', scope='forum',
                historyFile='/private/history.db', freshnessFile='/private/checkpoint.db', **changes)


def encode(rows=None):
    return json.dumps({'version': 1, 'bindings': rows if rows is not None else [row()]}).encode()


class BindingSettingsTests(unittest.TestCase):
    def test_default_off_and_invalid_configuration_are_fail_closed(self):
        self.assertIsNone(load_statement_bindings({}))
        for value in ['', 'relative', '/nonexistent-private-binding-file']:
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, '^Invalid statement source binding configuration$'):
                load_statement_bindings({CONFIG_NAME: value})

    def test_exact_binding_and_shared_store_for_separate_subjects(self):
        other = row(); other['subject'] = 'another-service'
        settings = parse_settings(encode([row(), other]))
        self.assertEqual(str(settings[0].tenant), TENANT)
        self.assertEqual(settings[0].history, Path('/private/history.db'))
        self.assertEqual(len(settings), 2)

    def test_postgres_binding_requires_one_private_source_and_keeps_tenants_separate(self):
        postgres = dict(tenant=TENANT, subject='s3rch-service', scope='forum',
                        postgresFile='/private/forum-postgres.json')
        [binding] = parse_settings(encode([postgres]))
        self.assertEqual(binding.postgres_file, Path(postgres['postgresFile']))
        self.assertIsNone(binding.history)
        with self.assertRaises(ValueError):
            parse_settings(encode([dict(postgres, historyFile='/private/history.db')]))
        with self.assertRaises(ValueError):
            parse_settings(encode([postgres, dict(postgres, tenant='b5ed86d0-cb50-4404-a5ac-410aab086a82')]))

    def test_postgres_binding_validates_checkpoint_and_closes_store_on_refusal(self):
        postgres = dict(tenant=TENANT, subject='s3rch-service', scope='forum',
                        postgresFile='/private/forum-postgres.json')
        source = Mock(tenant=TENANT, production_ready=True)
        modules = {
            'acl_service.interfaces.api.statement_routes': SimpleNamespace(
                StatementBinding=lambda _scope, value, **kwargs: SimpleNamespace(source=value)),
            'acl_service.infrastructure.forum_commit': SimpleNamespace(plane_forum_publication=Mock()),
        }
        with patch.dict(sys.modules, modules), patch('acl_service.infrastructure.statement_bindings._private_file',
                                                     side_effect=lambda path: io.BytesIO(encode([postgres]))):
            binding = load_statement_bindings({CONFIG_NAME: '/private/config.json'}, source_factory=lambda row: source)
            self.assertIs(binding[(UUID(TENANT), 's3rch-service', 'forum')].source, source)
            source.check_scope.assert_called_once_with('forum', forum=None, rotation_mode='witnessed')
            source.store.close.assert_not_called()
            source.check_scope.side_effect = ValueError('private checkpoint detail')
            with self.assertRaisesRegex(RuntimeError, '^Invalid statement source binding configuration$'):
                load_statement_bindings({CONFIG_NAME: '/private/config.json'}, source_factory=lambda row: source)
            source.store.close.assert_called_once()

    def test_forum_journal_uses_only_the_explicit_owner_chain_source(self):
        postgres = dict(tenant=TENANT, subject='s3rch-service', scope='forum',
                        postgresFile='/private/forum-postgres.json', rotationMode='owner-chain',
                        delegationAudience='https://test.s3r.ch')
        self.assertEqual(parse_settings(encode([postgres]))[0].delegation_audience, 'https://test.s3r.ch')
        for changes in ({'rotationMode': 'witnessed'}, {'delegationAudience': None},
                        {'delegationAudience': 'https://user@test.s3r.ch'},
                        {'delegationAudience': 'https://test.s3r.ch/path'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                parse_settings(encode([postgres | changes]))

    def test_plane_publication_uses_the_existing_tenant_journal_and_a_fixed_origin(self):
        binding = dict(tenant=TENANT, subject='s3rch-service', scope='forum',
                       postgresFile='/private/forum-postgres.json', rotationMode='owner-chain',
                       planePublicationOrigin='https://plane.example.test')
        with self.assertRaises(ValueError):
            parse_settings(encode([binding]))
        binding['delegationAudience'] = 'https://test.s3r.ch'
        [settings] = parse_settings(encode([binding]))
        self.assertEqual(settings.plane_publication_origin, 'https://plane.example.test')
        for origin in ('http://plane.example.test', 'https://plane.example.test/path',
                       'https://plane.example.test@wrong.example', 'https://plane.example.test:0'):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                parse_settings(encode([binding | {'planePublicationOrigin': origin}]))

    def test_test_signup_requires_a_single_explicit_test_witness_and_scope(self):
        row = dict(tenant=TENANT, subject='s3rch-service', scope='forum',
                   postgresFile='/private/forum-postgres.json', rotationMode='owner-chain',
                   delegationAudience='https://test.s3r.ch')
        signup = {'kid': 'test-witness', 'signingKeyFile': '/private/test-witness.pem'}
        self.assertIsNone(parse_settings(encode([row]))[0].test_signup)
        enabled = row | {'testSignup': signup}
        self.assertEqual(parse_settings(encode([enabled]))[0].test_signup,
                         ('test-witness', Path('/private/test-witness.pem')))
        for changes in ({'delegationAudience': 'https://s3r.ch'}, {'rotationMode': 'witnessed'},
                        {'testSignup': True}, {'testSignup': signup | {'signingKeyFile': 'relative'}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                parse_settings(encode([enabled | changes]))
        with self.assertRaises(ValueError):
            parse_settings(encode([enabled, enabled | {'scope': 'alternate'}]))

    def test_reject_invalid_envelopes_and_duplicate_json_fields(self):
        for data in [b'{}', b'[]', b'null', b'\xff', b'{',
                     b'{"version":1,"version":1,"bindings":[]}',
                     encode([]), encode([row()] * 65), b' ' * (MAX_CONFIG_BYTES + 1),
                     b'{"version":true,"bindings":[]}',
                     b'{"version":1,"bindings":{},"extra":1}']:
            with self.subTest(data=data[:80]), self.assertRaises((ValueError, UnicodeError)):
                parse_settings(data)

    def test_reject_invalid_identity_and_path_fields(self):
        cases = {'tenant': [None, 1, '', '00000000-0000-0000-0000-000000000000', TENANT.upper()],
                 'subject': [None, '', 'space subject', 'x' * 257, 'é'],
                 'scope': [None, '', '../forum', 'a/b', 'x' * 129],
                 'historyFile': [None, '', 'relative', '/a/../b', '/a//b', '/a/./b', '/' + 'x' * 4096]}
        for field, values in cases.items():
            for value in values:
                item = row(); item[field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    parse_settings(encode([item]))
        for item in [None, {}, dict(row(), extra=True)]:
            with self.assertRaises(ValueError): parse_settings(encode([item]))

    def test_reject_duplicate_bindings_and_conflicting_store_ownership(self):
        with self.assertRaises(ValueError): parse_settings(encode([row(), row()]))
        for changes in [{'freshnessFile': '/private/history.db'},
                        {'tenant': 'b5ed86d0-cb50-4404-a5ac-410aab086a82'},
                        {'subject': 'other', 'freshnessFile': '/private/other.db'},
                        {'subject': 'other', 'historyFile': '/private/checkpoint.db', 'freshnessFile': '/private/history.db'}]:
            item = row(); item.update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                parse_settings(encode([row(), item]))

    def test_private_file_rejects_public_permissions_symlinks_and_directories(self):
        # Model trusted root metadata; sandbox mounts may map uid 0 to nobody.
        original_stat = Path.stat
        def trusted_root_stat(path, *args, **kwargs):
            info = original_stat(path, *args, **kwargs)
            if path in (Path('/'), Path(tempfile.gettempdir())):
                return SimpleNamespace(st_uid=0, st_mode=info.st_mode)
            return info
        with tempfile.TemporaryDirectory() as directory, patch.object(Path, 'stat', trusted_root_stat):
            path = Path(directory) / 'binding.json'; path.write_bytes(encode()); path.chmod(0o600)
            with _private_file(path) as stream: self.assertEqual(stream.read(), encode())
            link = Path(directory) / 'link'; link.symlink_to(path)
            with self.assertRaises(ValueError): _private_file(link)
            path.chmod(0o640)
            with self.assertRaises(ValueError): _private_file(path)
            with self.assertRaises(ValueError): _private_file(Path(directory))
            path.chmod(0o600); Path(directory).chmod(0o777)
            try:
                with self.assertRaises(ValueError): _private_file(path)
            finally: Path(directory).chmod(0o700)

    def test_configuration_is_bounded_and_errors_do_not_expose_contents(self):
        stream = io.BytesIO(b'private-subject' * MAX_CONFIG_BYTES)
        with patch('acl_service.infrastructure.statement_bindings._private_file', return_value=stream), \
                patch('acl_service.infrastructure.statement_bindings._provisioned') as provisioned:
            with self.assertRaisesRegex(RuntimeError, '^Invalid statement source binding configuration$'):
                load_statement_bindings({CONFIG_NAME: '/private/config.json'})
            provisioned.assert_not_called()
        self.assertTrue(stream.closed)

    def test_rejects_cached_verifier_from_any_other_path(self):
        binding = BindingSettings(UUID(TENANT), 'service', 'forum', Path('/history'), Path('/freshness'))
        with patch.dict(sys.modules, {'history_admission': SimpleNamespace(__file__='/tmp/history_admission.py')}):
            with self.assertRaisesRegex(ValueError, 'unexpected verifier module'):
                _source(binding)

    def test_image_owned_verifiers_require_independent_checkpoint_store(self):
        binding = BindingSettings(UUID(TENANT), 'service', 'forum', Path('/history'), Path('/freshness'))
        store_factory = Mock(return_value=object()); source_factory = Mock(return_value=object())
        modules = {'history_admission': SimpleNamespace(__file__='/opt/acl-admission/history_admission.py'),
                   'statement_source': SimpleNamespace(__file__='/opt/acl-admission/statement_source.py', StatementSource=source_factory),
                   'acl_service.infrastructure.sqlite_history_store': SimpleNamespace(SqliteHistoryStore=store_factory)}
        with patch.dict(sys.modules, modules):
            self.assertIs(_source(binding), source_factory.return_value)
        store_factory.assert_called_once_with(binding.history, freshness_path=binding.freshness, require_authority_checkpoint=True)
        source_factory.assert_called_once_with(store_factory.return_value, TENANT)

    def test_failed_verifier_import_cannot_poison_later_attempts(self):
        binding = BindingSettings(UUID(TENANT), 'service', 'forum', Path('/history'), Path('/freshness'))
        loader = SimpleNamespace(exec_module=Mock(side_effect=RuntimeError('broken verifier')))
        with patch.dict(sys.modules), \
                patch('importlib.util.spec_from_file_location', return_value=SimpleNamespace(loader=loader)), \
                patch('importlib.util.module_from_spec', return_value=SimpleNamespace()):
            sys.modules.pop('history_admission', None)
            with self.assertRaisesRegex(RuntimeError, 'broken verifier'): _source(binding)
            self.assertNotIn('history_admission', sys.modules)

    def test_image_owned_statement_source_opens_and_cleans_up_postgres(self):
        binding = BindingSettings(UUID(TENANT), 'service', 'forum', None, None,
                                  postgres_file=Path('/private/forum-postgres.json'))
        settings = Mock()
        source_factory = Mock()
        read = Mock(return_value=settings)
        modules = {
            'history_admission': SimpleNamespace(__file__='/opt/acl-admission/history_admission.py'),
            'statement_source': SimpleNamespace(__file__='/opt/acl-admission/statement_source.py',
                                                 StatementSource=source_factory),
            'delegation_source': SimpleNamespace(__file__='/opt/acl-admission/delegation_source.py',
                                                 DelegationSource=Mock()),
            'acl_service.infrastructure.media_postgres_settings': SimpleNamespace(read_postgres_settings=read),
        }
        with patch.dict(sys.modules, modules):
            self.assertIs(_source(binding), source_factory.return_value)
            read.assert_called_once_with(binding.postgres_file, binding.tenant)
            settings.open.assert_called_once_with(read_snapshot=True, statements=True)
            source_factory.assert_called_once_with(settings.open.return_value, TENANT)
            with self.assertRaisesRegex(ValueError, 'restricted to statements'):
                _source(binding, delegations=True)
            source_factory.side_effect = ValueError('refused source')
            with self.assertRaisesRegex(ValueError, 'refused source'):
                _source(binding)
            settings.open.return_value.close.assert_called_once()


if __name__ == '__main__': unittest.main()
