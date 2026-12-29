"""Browser-authorized statements and delegations in one protected Plane forum."""
import base64
from dataclasses import dataclass, replace
import hashlib
import hmac
import json
import logging
import os
import re
from subprocess import TimeoutExpired
import time
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import HTTPException

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure import plane_journal
from acl_service.infrastructure.forum_owner_chain_floor import OwnerChainFloor, valid_floor_principal
from acl_service.infrastructure.issuer_credentials import _accounts, _KEY, enrollment_lookup
from acl_service.infrastructure.statement_bindings import _path, _private_file, _unique

CONFIG = 'S3RCH_ACL_FORUM_BINDINGS_FILE'
MAX_BYTES = 4 * 1024 * 1024


class _AppendRollover(HistoryConflict):
    """Only raised before a TEST delegation write reaches Plane."""


class _CreateRollover(HistoryConflict):
    """A verified create reached the next UTC second during initialization."""


def _require(condition):
    if not condition:
        raise AdmissionRejected('forum binding refused')


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _validate(row):
    _require(type(row) is dict and set(row) == {'tenant', 'source', 'principal', 'scope', 'forum', 'audience'}
             and all(type(value) is str for value in row.values()))
    for field in ('tenant', 'source'):
        value = UUID(row[field])
        _require(value.int and str(value) == row[field])
    audience = row['audience']
    url = urlsplit(audience)
    _require(_KEY.fullmatch(row['principal']) and re.fullmatch('[A-Za-z0-9_-]{1,128}', row['scope'])
             and re.fullmatch('forum_[!-~]{1,250}', row['forum']) and len(audience) <= 2048
             and url.hostname and url.username is None and audience == 'https://' + url.netloc.lower()
             and re.fullmatch(r'[a-z0-9.-]+(?::[0-9]+)?', url.netloc) and url.port != 0)


def _settings(browser, scope):
    if scope.startswith('squad_') and os.getenv('S3RCH_TEST_SQUAD_CREATION') == 'true':
        from controlplane_api.config import settings
        owner = browser.principal
        prefix = 'squad_' + hashlib.sha256(owner.encode()).hexdigest() + '_'
        if (str(browser.tenant) != 'afee9b29-1706-5590-bbbf-e58df8945ac0'
                or settings.keycloak_issuer != 'https://auth.test.hyperme.sh/realms/controlplane'
                or not re.fullmatch('squad_[0-9a-f]{64}_[0-9a-f]{32}', scope)):
            raise HTTPException(403, 'Invalid TEST squad grant')
        if not scope.startswith(prefix):
            # Resolve a potential contributor only against the checkpointed document.
            return None, 'https://test.s3r.ch'
        key = base64.urlsafe_b64decode(owner.replace('.', '')).hex()
        return 'forum_p_' + key + '_' + scope[-32:], 'https://test.s3r.ch'
    try:
        with _private_file(_path(os.environ.get(CONFIG))) as stream:
            data = stream.read(65537)
        _require(len(data) <= 65536)
        config = json.loads(data.decode(), object_pairs_hook=_unique)
        _require(type(config) is dict and set(config) == {'version', 'bindings'}
                 and type(config['version']) is int and config['version'] == 1
                 and type(config['bindings']) is list and 1 <= len(config['bindings']) <= 64)
        bindings, graphs = {}, {}
        for row in config['bindings']:
            _validate(row)
            graph = (row['tenant'], row['source'], row['scope'])
            identity = (row['forum'], row['audience'])
            key = (*graph, row['principal'])
            _require(key not in bindings and graphs.setdefault(graph, identity) == identity)
            bindings[key] = identity
    except (OSError, ValueError, RecursionError):
        raise HTTPException(503, 'Invalid browser forum bindings') from None
    selected = bindings.get((str(browser.tenant), browser.source, scope, browser.principal))
    if selected is None:
        raise HTTPException(403, 'No browser forum binding')
    return selected


def binding(browser, scope):
    from acl_service.interfaces.api.statement_routes import StatementBinding

    forum, audience = _settings(browser, scope)
    source = BrowserGraph(browser, scope, forum, audience, 'rows')
    delegation = BrowserGraph(browser, scope, forum, audience, 'delegationRows') if forum else None
    return StatementBinding(scope, source, delegation_source=delegation, owner_chain_snapshot=True)


def _protected_forum(forum, scope):
    _require(isinstance(forum, str) and re.fullmatch('forum_p_[a-f0-9]{192}_[a-f0-9]{32}', forum))
    raw = bytes.fromhex(forum[8:200])
    owner = '.'.join(base64.urlsafe_b64encode(part).decode() for part in (raw[:48], raw[48:]))
    _require(scope == 'squad_' + hashlib.sha256(owner.encode()).hexdigest() + '_' + forum[-32:])


def _decode(row, forum, at):
    raw = base64.b64decode(row['document'], validate=True)
    nonce = base64.b64decode(row['nonce'], validate=True)
    _require(len(raw) <= MAX_BYTES and len(nonce) == 32)
    doc = json.loads(raw.decode(), object_pairs_hook=_unique)
    _require(type(doc) is dict and (forum is None or doc.get('forum') == forum) and doc.get('rotationMode') == 'owner-chain'
             and type(doc.get('policyUntil')) is int and at < doc['policyUntil']
             and type(doc.get('rows')) is list and type(doc.get('delegationRows', [])) is list)
    _require(type(row['revision']) is int and 0 <= row['revision'] <= 2**53 - 1)
    inner = hashlib.sha256(_encoded(row['revision']) + nonce + raw).digest()
    _require(row['checkpoint'] == hashlib.sha256(_encoded([row['tenant'], row['scope']]) + inner).hexdigest())
    floors = row['floors']
    _require(type(floors) is dict and len(floors) <= 4096)
    for owner, floor in floors.items():
        _require(valid_floor_principal(owner))
        OwnerChainFloor.parse(floor)
    return doc, raw, nonce


@dataclass(frozen=True)
class BrowserGraph:
    browser: object
    scope: str
    forum: str | None
    audience: str
    row_field: str
    production_ready = True
    # Only the pure admission verifier methods run here.
    store = None
    clock = staticmethod(time.time)

    @property
    def tenant(self):
        return str(self.browser.tenant)

    def _guard(self, at, cancel):
        cancel()
        self.browser.guard(at)
        if _settings(self.browser, self.scope) != (self.forum, self.audience):
            raise HistoryConflict('forum binding changed')

    def _fence(self, row, at, raw, nonce):
        message = _encoded([self.tenant, self.scope, at, row['revision'],
                            hashlib.sha256(raw).hexdigest(), row['authorityDigest']])
        fence = hmac.digest(nonce, message, 'sha256')
        if self.row_field == 'delegationRows':
            fence = hmac.digest(nonce, b'forum-delegation-v1:' + fence, 'sha256')
        return fence.hex()

    def _resolution_input(self, rows, floors):
        key = self.browser.current_key
        for row in rows:
            if row['kind'] == 'owner-rotate' and row['record']['principal'] == self.browser.principal:
                key = row['record']['nextKey']
        return {'key': key, 'floors': floors}

    def _resolution(self, accounts, doc, at, floors):
        from statement_source import StatementSource
        return StatementSource._verify_statement_graph(
            self, accounts, doc, at, [], False,
            owner_resolution=self._resolution_input(doc['rows'], floors))

    def _verify(self, accounts, doc, at, rows):
        if self.row_field == 'delegationRows':
            from delegation_source import DelegationSource
            return DelegationSource._verify(self, accounts, doc, at, rows, True)
        from statement_source import StatementSource
        return StatementSource._verify_statement_graph(
            self, accounts, doc, at, rows, True,
            reader=self.browser.principal if self.forum is None else None)

    def _advance(self, accounts, doc, at, floors):
        return self._validated_floor(self._resolution(accounts, doc, at, floors), floors)

    def _verified_delegations(self, accounts, doc, at, rows, floors):
        from delegation_source import DelegationSource
        verified = DelegationSource._verify(
            self, accounts, doc, at, rows, True,
            browser_resolution=self._resolution_input(doc['rows'], floors))
        return verified, self._validated_floor(verified['resolution'], floors)

    def _verified_squad(self, accounts, doc, at, rows, floors):
        from statement_source import StatementSource
        verified = StatementSource._verify_statement_graph(
            self, accounts, doc, at, rows, not rows,
            reader=self.browser.principal if self.forum is None else None,
            browser_resolution=self._resolution_input(rows or doc['rows'], floors))
        return verified, self._validated_floor(verified['resolution'], floors)

    def _validated_floor(self, resolution, floors):
        if resolution == {'conflict': True}:
            raise HistoryConflict('owner-chain history changed')
        owner = self.browser.principal
        _require(set(resolution) == {'principal', 'next'} and resolution['principal'] == owner)
        if resolution['next'] is None:
            _require(owner not in floors)
            return {}
        after = OwnerChainFloor.parse(resolution['next'])
        if owner in floors:
            _require(OwnerChainFloor.parse(floors[owner]).allows(after))
        return {owner: after.to_json()}

    def _reader(self):
        if not self.scope.startswith('squad_') or not os.environ.get('S3RCH_ACL_ENROLLMENT_ISSUER'):
            return {}
        return dict(reader=self.browser.principal, readerDigest=self.browser.authority_digest)

    def _initialize(self, context, rows, cancel):
        owner = self.browser.principal
        at = context['evaluatedAt']
        rotation, ownership = rows
        record = rotation['record']
        _require(record['seq'] == 1 and record['prevKey'] == owner and record['prevId'] == '0' * 64
                 and ownership['kind'] == 'object' and ownership['soul'] == self.forum
                 and ownership['record']['object'] == self.forum
                 and record['issuedAt'] <= ownership['record']['issuedAt'] <= at)
        lookup = {}
        if self._reader():
            lookup = enrollment_lookup(dict(kind='oidc', iss=os.environ['S3RCH_ACL_ENROLLMENT_ISSUER'],
                                            tenant=self.tenant, sub=self.browser.subject), self.tenant)
        try:
            result = self.browser.credentials._request('read', context, **lookup)
        except HistoryConflict as exc:
            if lookup and int(self.clock()) == at + 1:
                raise _CreateRollover('credential read') from exc
            raise
        digest = self.browser.authority_digest
        if result['authorityDigest'] != digest:
            raise HistoryConflict('credential changed')
        accounts, observed = _accounts(result['accounts'])
        _require(owner in accounts and not any(observed.values()))
        doc = dict(forum=self.forum, rows=[], rotationMode='owner-chain',
                   policy=self.browser.trust, policyUntil=self.browser.policy['until'])
        if self._reader():
            verified, floors = self._verified_squad(accounts, doc, at, rows, {})
        else:
            verified = self._owner_records(accounts, doc, at, rows)
            floors = self._advance(accounts, doc | {'rows': rows}, at, {})
        _require(verified['retainedRows'] == rows and verified['heads'] == {})
        stage = 'before-initialize'
        try:
            self._guard(at, cancel)
            stage = 'initialize'
            saved = plane_journal.request('statements/initialize', context, authorityDigest=digest,
                                          scope=self.scope, rotation=record, ownership=ownership['record'],
                                          policy=doc['policy'], policyUntil=doc['policyUntil'], floor=floors[owner], **self._reader())
            stage = 'confirmation'
            _require(saved['authorityDigest'] == digest and saved['revision'] == 0 and saved['floors'] == floors
                     and saved['forum'] == self.forum and re.fullmatch('[0-9a-f]{64}', saved['checkpoint']))
            self._guard(at, cancel)
        except HistoryConflict as exc:
            if self._reader() and int(self.clock()) == at + 1:
                logging.getLogger(__name__).warning('Squad create conflict across UTC boundary at %s', stage)
                raise _CreateRollover(stage) from exc
            raise
        return True

    def _owner_records(self, accounts, doc, at, rows):
        from statement_source import StatementSource
        return StatementSource._verify_statement_graph(self, accounts, doc, at, rows, False)

    def owner_change(self, operation, body, cancel, *, refresh=None):
        rows = body['rows']
        owner = self.browser.principal
        _require(self.forum is not None and self.row_field == 'rows' and type(rows) is list and 1 <= len(rows) <= 65
                 and len(_encoded(rows)) <= 65536 and all(type(r) is dict and type(r.get('record')) is dict for r in rows)
                 and rows[0].get('kind') == 'owner-rotate' and rows[0]['record'].get('principal') == owner
                 and all(r.get('kind') in ('object', 'see', 'post') and r['record'].get('owner') == owner
                         for r in rows[1:]))
        fence = body.get('fence')
        if operation == 'create':
            _require(len(rows) == 2 and body['forum'] == self.forum)
        else:
            _require(operation == 'rotate' and isinstance(fence, str) and re.fullmatch('[0-9a-f]{64}', fence))
        at = body['evaluatedAt']
        try:
            return self._operation(self.scope, at, cancel, rows, fence, operation)
        except _CreateRollover:
            if refresh is None or operation != 'create':
                raise
            # Plane accepts a repeated initialization only for identical revision-zero
            # content and floors. Never mint a new forum or carry a decision forward.
            cancel()
            fresh = refresh()
            if fresh != self.browser:
                raise HistoryConflict('Squad authority changed') from None
            return replace(self, browser=fresh)._operation(self.scope, at + 1, cancel, rows, fence, operation)

    def _rotate(self, accounts, doc, at, rows, floors):
        floor = floors[self.browser.principal]
        record = rows[0]['record']
        _require(record['seq'] == floor['headSeq'] + 1 and record['prevId'] == floor['headId'])
        # Re-sign only existing authority. Keep all historic rows, including cancellations.
        def authority(row):
            return _encoded([row['kind'], row['soul'], {k: v for k, v in row['record'].items()
                                                        if k not in ('sig', 'issuedAt')}])
        held = {authority(r) for r in doc['rows'] if r['kind'] != 'owner-rotate'}
        _require(all(authority(r) in held for r in rows[1:]))
        verified = self._owner_records(accounts, doc, at, rows)
        _require(len(verified['retainedRows']) == len(doc['rows']) + len(rows))
        return verified

    def _before_write(self, at, cancel, rollover):
        if rollover and int(self.clock()) == at + 1:
            raise _AppendRollover('Squad delegation crossed UTC boundary')
        self._guard(at, cancel)

    def _evaluate(self, scope, at, cancel, rows, expected, operation=None, fence_at=None, rollover=False):
        _require(scope == self.scope and type(at) is int)
        if (operation == 'create' and self._reader() and getattr(self.browser, 'started_at', None) == at
                and int(self.clock()) == at + 1):
            raise _CreateRollover('credential binding')
        self._before_write(at, cancel, rollover)
        context = dict(tenant=self.tenant, source=self.browser.source, evaluatedAt=at)
        if operation == 'create':
            return self._initialize(context, rows, cancel)
        reader = self._reader()
        if (reader and operation is None and self.row_field == 'rows' and self.forum is not None
                and len(rows) == 2 and {r['kind'] for r in rows} == {'see', 'post'}):
            target = rows[0]['record'].get('accessor')
            _require(isinstance(target, str) and _KEY.fullmatch(target) and target != self.browser.principal
                     and all(r['record'].get('accessor') == target
                             and r['record'].get('object') == self.forum for r in rows))
            reader['grantTarget'] = target
        try:
            row = plane_journal.request('statements/read', context, scope=scope, **reader)
        except HistoryConflict as exc:
            if rollover and int(self.clock()) == at + 1:
                raise _AppendRollover('journal read') from exc
            raise
        if row.get('scope') != scope or (not reader and row.get('authorityDigest') != self.browser.authority_digest):
            raise HistoryConflict('forum authority changed')
        doc, raw, nonce = _decode(row, self.forum, at)
        if self.forum is None:
            _protected_forum(doc.get('forum'), self.scope)
        _require(doc.get('policy') == self.browser.trust)
        fence = self._fence(row, at if fence_at is None else fence_at, raw, nonce)
        if rows and not hmac.compare_digest(fence, expected):
            raise HistoryConflict('forum snapshot changed')
        accounts, observed = _accounts(row['accounts'])
        _require(self.browser.principal in accounts and not any(observed.values()))
        if 'grantTarget' in reader:
            proposed, seen = _accounts([row['grantAccount']])
            _require(set(proposed) == {reader['grantTarget']} and not any(seen.values())
                     and re.fullmatch('[0-9a-f]{64}', row['grantDigest']))
            accounts.update(proposed)
            reader['grantDigest'] = row['grantDigest']
        if reader and self.row_field == 'delegationRows' and operation is None:
            verified, floors = self._verified_delegations(accounts, doc, at, rows, row['floors'])
        elif reader and self.row_field == 'rows' and not rows and operation is None:
            verified, floors = self._verified_squad(accounts, doc, at, rows, row['floors'])
        else:
            floors = self._advance(accounts, doc, at, row['floors'])
            if operation == 'rotate':
                verified = self._rotate(accounts, doc, at, rows, floors)
                floors = self._advance(accounts, doc | {'rows': verified['retainedRows']}, at, floors)
            else:
                verified = self._verify(accounts, doc, at, rows)
        snapshot = verified['snapshot']
        _require(verified['heads'] == {} and snapshot['completeThrough'] == at
                 and len(snapshot['rows']) <= 1024 and len(_encoded(snapshot)) <= MAX_BYTES)
        changes = dict(scope=scope, authorityDigest=row['authorityDigest'], expectedRevision=row['revision'],
                       expectedCheckpoint=row['checkpoint'], expectedFloors=row['floors'], floors=floors)
        updated = raw
        if rows:
            retained = verified['retainedRows'] if self.row_field == 'rows' else snapshot['rows']
            if retained != doc.get(self.row_field, []):
                updated = _encoded(doc | {self.row_field: retained})
                _require(len(updated) <= MAX_BYTES)
                changes['document'] = base64.b64encode(updated).decode()
        self._before_write(at, cancel, rollover)
        saved = plane_journal.request('statements/commit', context, **changes, **reader)
        revision = row['revision'] + int('document' in changes)
        inner = hashlib.sha256(_encoded(revision) + nonce + updated).digest()
        _require(saved.get('checkpoint') == hashlib.sha256(_encoded([self.tenant, scope]) + inner).hexdigest())
        _require(saved.get('scope') == scope and saved.get('authorityDigest') == row['authorityDigest']
                 and type(saved.get('revision')) is int and saved['revision'] == revision
                 and saved.get('floors') == row['floors'] | floors)
        self._guard(at, cancel)
        return True if rows else {'snapshot': snapshot, 'fence': fence}

    def _operation(self, *args, **kwargs):
        try:
            return self._evaluate(*args, **kwargs)
        except (AdmissionRejected, HistoryConflict):
            raise
        except (KeyError, TypeError, ValueError, RecursionError, TimeoutExpired, OSError):
            raise AdmissionRejected('forum admission unavailable') from None

    def read(self, scope, at, cancel, *, owner_chain=False):
        return self._operation(scope, at, cancel, [], None)

    def append(self, scope, at, fence, rows, cancel, *, refresh=None):
        _require(isinstance(fence, str) and re.fullmatch('[0-9a-f]{64}', fence)
                 and type(rows) is list and 1 <= len(rows) <= 65 and len(_encoded(rows)) <= 65536)
        field = 'principal' if self.row_field == 'delegationRows' else 'owner'
        _require(all(type(row) is dict and type(row.get('record')) is dict
                     and row['record'].get(field) == self.browser.principal for row in rows))
        rollover = (refresh is not None and self.row_field == 'delegationRows'
                    and os.getenv('S3RCH_TEST_SQUAD_CREATION') == 'true' and bool(self._reader()))
        try:
            return self._operation(scope, at, cancel, rows, fence, rollover=rollover)
        except _AppendRollover:
            cancel()
            fresh = refresh()
            if fresh != self.browser:
                raise HistoryConflict('Squad authority changed') from None
            # Recompute the original fence against the freshly read journal.
            # All authorization and signature checks use the new second.
            return replace(self, browser=fresh)._operation(scope, at + 1, cancel, rows, fence, fence_at=at)
