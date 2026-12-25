"""Browser-authorized statements and delegations in one protected Plane forum."""
import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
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
from acl_service.infrastructure.issuer_credentials import _accounts, _KEY
from acl_service.infrastructure.statement_bindings import _path, _private_file, _unique

CONFIG = 'S3RCH_ACL_FORUM_BINDINGS_FILE'
MAX_BYTES = 4 * 1024 * 1024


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
    delegation = BrowserGraph(browser, scope, forum, audience, 'delegationRows')
    return StatementBinding(scope, source, delegation_source=delegation, owner_chain_snapshot=True)


def _decode(row, forum, at):
    raw = base64.b64decode(row['document'], validate=True)
    nonce = base64.b64decode(row['nonce'], validate=True)
    _require(len(raw) <= MAX_BYTES and len(nonce) == 32)
    doc = json.loads(raw.decode(), object_pairs_hook=_unique)
    _require(type(doc) is dict and doc.get('forum') == forum and doc.get('rotationMode') == 'owner-chain'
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
    forum: str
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

    def _resolution(self, accounts, doc, at, floors):
        from statement_source import StatementSource
        return StatementSource._verify_statement_graph(
            self, accounts, doc, at, [], False,
            owner_resolution={'key': self.browser.current_key, 'floors': floors})

    def _verify(self, accounts, doc, at, rows):
        if self.row_field == 'delegationRows':
            from delegation_source import DelegationSource
            return DelegationSource._verify(self, accounts, doc, at, rows, True)
        from statement_source import StatementSource
        return StatementSource._verify_statement_graph(self, accounts, doc, at, rows, True)

    def _advance(self, accounts, doc, at, floors):
        resolution = self._resolution(accounts, doc, at, floors)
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

    def _evaluate(self, scope, at, cancel, rows, expected):
        _require(scope == self.scope and type(at) is int)
        self._guard(at, cancel)
        context = dict(tenant=self.tenant, source=self.browser.source, evaluatedAt=at)
        row = plane_journal.request('statements/read', context, scope=scope)
        if row.get('scope') != scope or row.get('authorityDigest') != self.browser.authority_digest:
            raise HistoryConflict('forum authority changed')
        doc, raw, nonce = _decode(row, self.forum, at)
        _require(doc.get('policy') == self.browser.trust)
        fence = self._fence(row, at, raw, nonce)
        if rows and not hmac.compare_digest(fence, expected):
            raise HistoryConflict('forum snapshot changed')
        accounts, observed = _accounts(row['accounts'])
        _require(self.browser.principal in accounts and not any(observed.values()))
        floors = self._advance(accounts, doc, at, row['floors'])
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
        self._guard(at, cancel)
        saved = plane_journal.request('statements/commit', context, **changes)
        revision = row['revision'] + int('document' in changes)
        inner = hashlib.sha256(_encoded(revision) + nonce + updated).digest()
        _require(saved.get('checkpoint') == hashlib.sha256(_encoded([self.tenant, scope]) + inner).hexdigest())
        _require(saved.get('scope') == scope and saved.get('authorityDigest') == row['authorityDigest']
                 and type(saved.get('revision')) is int and saved['revision'] == revision
                 and saved.get('floors') == row['floors'] | floors)
        self._guard(at, cancel)
        return True if rows else {'snapshot': snapshot, 'fence': fence}

    def _operation(self, *args):
        try:
            return self._evaluate(*args)
        except (AdmissionRejected, HistoryConflict):
            raise
        except (KeyError, TypeError, ValueError, RecursionError, TimeoutExpired, OSError):
            raise AdmissionRejected('forum admission unavailable') from None

    def read(self, scope, at, cancel, *, owner_chain=False):
        return self._operation(scope, at, cancel, [], None)

    def append(self, scope, at, fence, rows, cancel):
        _require(isinstance(fence, str) and re.fullmatch('[0-9a-f]{64}', fence)
                 and type(rows) is list and 1 <= len(rows) <= 65 and len(_encoded(rows)) <= 65536)
        field = 'principal' if self.row_field == 'delegationRows' else 'owner'
        _require(all(type(row) is dict and type(row.get('record')) is dict
                     and row['record'].get(field) == self.browser.principal for row in rows))
        return self._operation(scope, at, cancel, rows, fence)
