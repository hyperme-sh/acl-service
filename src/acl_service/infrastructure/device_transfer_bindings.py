"""Explicit subject bindings and reloadable, expiring transfer eligibility."""
import copy
from dataclasses import dataclass
import importlib.util
import json
import os
import re
from pathlib import Path
import sys
from uuid import UUID
from acl_service.domain.history_store import AdmissionRejected
from acl_service.infrastructure.contact_bindings import parse_settings
from acl_service.infrastructure.media_postgres_settings import read_postgres_settings
from acl_service.infrastructure.statement_bindings import _path, _private_file, _unique
from acl_service.domain.device_transfer import scope_value, principal_value


@dataclass(frozen=True)
class DeviceTransferBinding:
    principal: str | None
    source: object


def policy_reader(path, *, wallet=False, statements=False):
    def read(at):
        with _private_file(path) as stream: raw = stream.read(65537)
        if len(raw) > 65536: raise AdmissionRejected('transfer policy capacity')
        p = json.loads(raw, object_pairs_hook=_unique)
        fields = {'version','from','until','trust','scopes','activePrincipals'}
        if wallet and isinstance(p, dict):
            fields.update(key for key in ('testSignupScope', 'walletChainId') if key in p)
        if (type(p) is not dict or set(p) != fields
                or type(p['version']) is not int or p['version'] != (2 if wallet else 1)
                or type(p['from']) is not int or type(p['until']) is not int
                or not 0 <= p['from'] <= at < p['until'] <= 9007199254740
                or type(p['trust']) is not dict or set(p['trust']) != {'jwks','policy','pinnedIss'}
                or type(p['scopes']) is not list or not 1 <= len(p['scopes']) <= 32
                or type(p['activePrincipals']) is not list or len(p['activePrincipals']) > 64):
            raise AdmissionRejected('transfer policy refused')
        if 'walletChainId' in p and (type(p['walletChainId']) is not int or p['walletChainId'] not in (8453, 84532)):
            raise AdmissionRejected('wallet contract chain refused')
        for scope in p['scopes']: scope_value(scope)
        if 'testSignupScope' in p:
            if (not statements or type(p['testSignupScope']) is not str or not re.fullmatch('[A-Za-z0-9_-]{1,128}', p['testSignupScope'])
                    or any(scope['sourceOrigin'] != 'https://test.s3r.ch' or scope['destinationOrigin'] != 'https://test.s3r.ch'
                           for scope in p['scopes'])):
                raise AdmissionRejected('TEST signup scope refused')
        for principal in p['activePrincipals']: principal_value(principal)
        return copy.deepcopy(p)
    return read


def _source(settings, policy, *, statements=False):
    for name in ('history_admission','statement_source','device_transfer_source'):
        path = Path('/opt/acl-admission') / (name + '.py')
        if name in sys.modules:
            if Path(sys.modules[name].__file__) != path: raise ValueError('unexpected verifier module')
            continue
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try: spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    store = settings.open(statements=statements)
    try: return sys.modules['device_transfer_source'].DeviceTransferSource(store, policy)
    except BaseException:
        store.close()
        raise


@dataclass(frozen=True)
class WalletBindingRow:
    tenant: UUID
    subject: str
    postgres_file: Path
    policy_file: Path
    statements: bool
    principal: None = None


def wallet_binding_rows(config):
    if (set(config) != {'version', 'bindings'} or type(config['bindings']) is not list
            or not 1 <= len(config['bindings']) <= 64):
        raise ValueError('invalid wallet bindings')
    for row in config['bindings']:
        if type(row) is not dict or set(row) != {'tenant', 'subject', 'postgresFile', 'policyFile', 'store'}:
            raise ValueError('invalid wallet binding')
        tenant = UUID(row['tenant'])
        if not tenant.int or str(tenant) != row['tenant'] or type(row['subject']) is not str or not re.fullmatch(r'[!-~]{1,256}', row['subject']):
            raise ValueError('invalid wallet binding identity')
        if row['store'] not in ('media', 'statement'):
            raise ValueError('invalid wallet transfer store')
        yield WalletBindingRow(tenant, row['subject'], _path(row['postgresFile']), _path(row['policyFile']),
                               row['store'] == 'statement')


def load_device_transfer_bindings(environ=None, *, source_factory=None):
    configured = (os.environ if environ is None else environ).get('SOCIACL_DEVICE_TRANSFER_BINDINGS_FILE')
    if configured is None: return None
    sources, policies = {}, {}
    try:
        with _private_file(_path(configured)) as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError('transfer binding capacity')
        config = json.loads(raw, object_pairs_hook=_unique)
        wallet = type(config) is dict and type(config.get('version')) is int and config['version'] == 2
        rows = wallet_binding_rows(config) if wallet else parse_settings(raw)
        result = {}
        for row in rows:
            settings = read_postgres_settings(row.postgres_file, row.tenant)
            statements = wallet and row.statements
            key = (settings.tenant, settings.source, settings.history_schema, settings.checkpoint_schema, settings.database_url)
            policy_binding = (row.policy_file, statements)
            if key in policies and policies[key] != policy_binding: raise ValueError('conflicting transfer policy')
            policies[key] = policy_binding
            if (row.tenant, row.subject) in result:
                raise ValueError('duplicate transfer subject')
            if key not in sources:
                policy = policy_reader(row.policy_file, wallet=wallet, statements=statements)
                sources[key] = source_factory(settings, policy) if source_factory else _source(settings, policy, statements=statements)
            result[(row.tenant, row.subject)] = DeviceTransferBinding(row.principal, sources[key])
        return result
    except Exception:
        for source in sources.values(): source.store.close()
        raise ValueError('Invalid transfer source configuration') from None
