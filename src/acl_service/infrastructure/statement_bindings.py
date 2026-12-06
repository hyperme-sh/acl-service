"""Default-off bindings to already provisioned, protected statement stores."""
from contextlib import closing
from dataclasses import dataclass
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from urllib.parse import urlsplit
from uuid import UUID

CONFIG_NAME = 'SOCIACL_STATEMENT_BINDINGS_FILE'
MAX_CONFIG_BYTES = 65536

@dataclass(frozen=True)
class BindingSettings:
    tenant: UUID
    subject: str
    scope: str
    history: Path | None
    freshness: Path | None
    plane_publication_origin: str | None = None
    postgres_file: Path | None = None
    initialize_empty_floor: bool = False
    rotation_mode: str = 'witnessed'
    delegation_audience: str | None = None
    test_signup: tuple[str, Path] | None = None
    owner_chain_resolve: bool = False


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate configuration field')
    return result


def _path(value):
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise ValueError('invalid path')
    path = Path(value)
    if not path.is_absolute() or str(path) != value or '..' in path.parts:
        raise ValueError('canonical absolute path required')
    return path


def parse_settings(data: bytes) -> tuple[BindingSettings, ...]:
    if len(data) > MAX_CONFIG_BYTES:
        raise ValueError('oversized configuration')
    value = json.loads(data.decode('utf-8'), object_pairs_hook=_unique)
    if (not isinstance(value, dict) or set(value) != {'version', 'bindings'}
            or type(value['version']) is not int or value['version'] != 1
            or not isinstance(value['bindings'], list) or not 1 <= len(value['bindings']) <= 64):
        raise ValueError('invalid configuration')
    result, keys, stores, audiences, signup_stores = [], set(), {}, {}, {}
    for row in value['bindings']:
        required = {'tenant', 'subject', 'scope'}
        if not isinstance(row, dict):
            raise ValueError('invalid binding')
        storage = set(row) - required - {
            'planePublicationOrigin', 'initializeEmptyFloor', 'rotationMode', 'delegationAudience', 'testSignup',
            'ownerChainResolve',
        }
        if not required <= row.keys() or storage not in ({'historyFile', 'freshnessFile'}, {'postgresFile'}):
            raise ValueError('invalid binding')
        if not isinstance(row['tenant'], str):
            raise ValueError('canonical tenant required')
        tenant = UUID(row['tenant'])
        if not tenant.int or str(tenant) != row['tenant']:
            raise ValueError('canonical tenant required')
        subject, scope = row['subject'], row['scope']
        if (not isinstance(subject, str) or not re.fullmatch(r'[\x21-\x7e]{1,256}', subject)
                or not isinstance(scope, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', scope)):
            raise ValueError('invalid binding identity')
        postgres_file = _path(row['postgresFile']) if 'postgresFile' in row else None
        initialize_empty = row.get('initializeEmptyFloor', False)
        if type(initialize_empty) is not bool or (initialize_empty and postgres_file is None):
            raise ValueError('empty floor initialization requires a PostgreSQL binding')
        rotation_mode = row.get('rotationMode', 'witnessed')
        if rotation_mode not in ('witnessed', 'owner-chain') or (rotation_mode == 'owner-chain' and postgres_file is None):
            raise ValueError('owner-chain mode requires a PostgreSQL binding')
        owner_chain_resolve = row.get('ownerChainResolve', False)
        if type(owner_chain_resolve) is not bool or (owner_chain_resolve and (
                rotation_mode != 'owner-chain' or scope != 's3rch-forum-agent'
                or re.fullmatch(r'apikey:[a-f0-9-]{36}', subject) is None
                or str(UUID(subject.removeprefix('apikey:'))) != subject.removeprefix('apikey:')
                or not UUID(subject.removeprefix('apikey:')).int)):
            raise ValueError('owner-chain resolution requires a dedicated service binding')
        audience = row.get('delegationAudience')
        if 'delegationAudience' in row:
            if rotation_mode != 'owner-chain' or not isinstance(audience, str) or len(audience) > 2048:
                raise ValueError('forum delegation requires a PostgreSQL owner-chain binding')
            origin = urlsplit(audience)
            if (origin.scheme != 'https' or not origin.hostname or origin.username or origin.password
                    or audience != 'https://' + origin.netloc or origin.netloc != origin.netloc.lower()):
                raise ValueError('canonical HTTPS delegation audience required')
            scope_key = (tenant, postgres_file, scope)
            if audiences.setdefault(scope_key, audience) != audience:
                raise ValueError('conflicting forum delegation audiences')
        test_signup = None
        if 'testSignup' in row:
            signup = row['testSignup']
            if (rotation_mode != 'owner-chain' or audience != 'https://test.s3r.ch'
                    or not isinstance(signup, dict) or set(signup) != {'kid', 'signingKeyFile'}
                    or not isinstance(signup['kid'], str) or not re.fullmatch(r'[!-~]{1,128}', signup['kid'])):
                raise ValueError('TEST signup requires a TEST owner-chain binding and witness')
            test_signup = (signup['kid'], _path(signup['signingKeyFile']))
            if signup_stores.setdefault(postgres_file, (scope, test_signup)) != (scope, test_signup):
                raise ValueError('TEST signup requires one scope and witness per source')
        history = _path(row['historyFile']) if postgres_file is None else None
        freshness = _path(row['freshnessFile']) if postgres_file is None else None
        key = (tenant, subject, scope)
        if key in keys or (postgres_file is None and history == freshness):
            raise ValueError('duplicate binding or store')
        pair = (tenant, history, freshness, postgres_file)
        for path in (postgres_file,) if postgres_file is not None else (history, freshness):
            if path in stores and stores[path] != pair:
                raise ValueError('store has conflicting tenant or checkpoint')
            stores[path] = pair
        keys.add(key)
        publication_origin = None
        if 'planePublicationOrigin' in row:
            if audience is None:
                raise ValueError('Plane publication requires a forum delegation journal')
            from acl_service.infrastructure.forum_commit import plane_publication_origin
            publication_origin = plane_publication_origin(row['planePublicationOrigin'])
        result.append(BindingSettings(tenant, subject, scope, history, freshness, publication_origin, postgres_file,
                                      initialize_empty, rotation_mode, audience, test_signup, owner_chain_resolve))
    return tuple(result)


def _private_file(path: Path):
    if path.resolve() != path:
        raise ValueError('symlink paths are not allowed')
    for parent in path.parents:
        info = parent.stat()
        if info.st_uid not in (0, os.getuid()) or (info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)):
            raise ValueError('untrusted parent directory')
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid()) or info.st_mode & 0o077:
            raise ValueError('private regular file required')
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def _provisioned(binding):
    if binding.history is None or binding.freshness is None:
        raise ValueError('provisioned SQLite history and freshness required')
    for path in (binding.history, binding.freshness):
        with _private_file(path):
            pass
    if os.path.samefile(binding.history, binding.freshness):
        raise ValueError('independent stores required')
    with closing(sqlite3.connect(binding.history.as_uri() + '?mode=ro', uri=True)) as db:
        if db.execute('SELECT tenant FROM statement_tenant WHERE id=1').fetchone() != (str(binding.tenant),):
            raise ValueError('tenant is not provisioned')
        if db.execute('SELECT 1 FROM statement_scopes WHERE scope=?', (binding.scope,)).fetchone() != (1,):
            raise ValueError('scope is not provisioned')
    with closing(sqlite3.connect(binding.freshness.as_uri() + '?mode=ro', uri=True)) as db:
        if not db.execute('SELECT digest FROM authority_checkpoint WHERE id=1').fetchone():
            raise ValueError('authority checkpoint is not provisioned')
        if not db.execute('SELECT digest FROM statement_checkpoints WHERE scope=?', (binding.scope,)).fetchone():
            raise ValueError('graph checkpoint is not provisioned')


def _load_verifiers(*names):
    # Only load the verifier shipped in the image, never a configured module path.
    for name in names:
        path = Path('/opt/acl-admission') / (name + '.py')
        existing = sys.modules.get(name)
        if existing is not None:
            if Path(existing.__file__) != path:
                raise ValueError('unexpected verifier module')
            continue
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise


def _source(binding, *, delegations=False):
    _load_verifiers('history_admission', 'statement_source')
    if delegations:
        _load_verifiers('delegation_source')
    source_type = sys.modules['delegation_source'].DelegationSource if delegations else sys.modules['statement_source'].StatementSource
    if binding.postgres_file is None:
        from acl_service.infrastructure.sqlite_history_store import SqliteHistoryStore
        store = SqliteHistoryStore(binding.history, freshness_path=binding.freshness, require_authority_checkpoint=True)
        return source_type(store, str(binding.tenant))
    if delegations:
        raise ValueError('PostgreSQL binding is restricted to statements')
    from acl_service.infrastructure.media_postgres_settings import read_postgres_settings
    settings = read_postgres_settings(binding.postgres_file, binding.tenant)
    store = settings.open(read_snapshot=True, statements=True)
    try:
        return source_type(store, str(binding.tenant))
    except BaseException:
        store.close()
        raise


def _test_signup_witness(kid, path):
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from acl_service.domain.keyring_store import StoreRejected
    from acl_service.infrastructure.witness_signer import WitnessKey, WitnessRejected, WitnessSigner

    with _private_file(path) as stream:
        pem = stream.read(8193)
    if len(pem) > 8192:
        raise ValueError('signing key too large')
    private = load_pem_private_key(pem, password=None)
    if not isinstance(private, ec.EllipticCurvePrivateKey) or not isinstance(private.curve, ec.SECP256R1):
        raise ValueError('TEST signup witness requires P-256')

    def sign(policy, principal, epub, issued_at):
        try:
            trusted = [key for key in policy['jwks']['keys'] if key.get('kid') == kid]
            if len(trusted) != 1:
                raise WitnessRejected()
            key = WitnessKey(kid, trusted[0].get('notBefore'), trusted[0].get('notAfter'), private.public_key())
            public = key.jwk()
            if any(trusted[0].get(field) != public[field] for field in ('kty', 'crv', 'x', 'y')):
                raise WitnessRejected()
            return WitnessSigner(key, private).sign_verified(
                {'typ': 'sociacl-genesis-epub-attest-v1', 'principal': principal, 'epub': epub},
                issued_at=issued_at,
            )
        except WitnessRejected as exc:
            raise StoreRejected() from exc
    return sign


def load_statement_bindings(environ=None, *, source_factory=None):
    env = os.environ if environ is None else environ
    configured = env.get(CONFIG_NAME)
    if configured is None:
        return None
    sources = {}
    try:
        with _private_file(_path(configured)) as stream:
            settings = parse_settings(stream.read(MAX_CONFIG_BYTES + 1))
        # Validate every existing store before constructing any source. This path
        # never creates a database, enrolls an identity or provisions a graph.
        for binding in settings:
            if binding.postgres_file is None:
                _provisioned(binding)
        from acl_service.interfaces.api.statement_routes import StatementBinding
        from acl_service.infrastructure.forum_commit import plane_forum_publication
        from acl_service.infrastructure.forum_owner_chain_floor import PostgresForumOwnerChainFloors
        result = {}
        for binding in settings:
            key = (binding.tenant, binding.history, binding.freshness, binding.postgres_file)
            if key not in sources:
                sources[key] = (source_factory or _source)(binding)
            source = sources[key]
            if not source.production_ready or source.tenant != str(binding.tenant):
                raise ValueError('protected source required')
            if binding.postgres_file is not None:
                source.check_scope(binding.scope, forum=None, rotation_mode=binding.rotation_mode)
            publication = None
            if binding.plane_publication_origin is not None:
                publication = plane_forum_publication(binding.plane_publication_origin, binding.tenant)
            delegation_source = None
            if binding.delegation_audience is not None:
                _load_verifiers('delegation_source')
                delegation_source = sys.modules['delegation_source'].DelegationSource(
                    source.store, str(binding.tenant), audience=binding.delegation_audience)
            result[(binding.tenant, binding.subject, binding.scope)] = StatementBinding(
                binding.scope, source, forum_publication=publication, delegation_source=delegation_source,
                test_signup=_test_signup_witness(*binding.test_signup) if binding.test_signup else None,
                owner_chain_floors=PostgresForumOwnerChainFloors(source.store)
                if binding.postgres_file is not None else None,
                owner_chain_snapshot=binding.rotation_mode == 'owner-chain',
                owner_chain_resolve=binding.owner_chain_resolve)
        return result
    except Exception:
        for key, source in sources.items():
            if key[-1] is not None:
                source.store.close()
        # Do not print private subjects, paths, file contents or verifier inputs.
        raise RuntimeError('Invalid statement source binding configuration') from None
