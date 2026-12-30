"""Resolve one issuer credential against a complete, fenced Plane domain."""
import base64
import hashlib
import json
import os
import re
import time

import httpx

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict, HistorySnapshot
from acl_service.infrastructure.statement_bindings import _unique

_KEY = re.compile(r'[A-Za-z0-9_-]{64}[.][A-Za-z0-9_-]{64}')
_MAX = 4 * 1024 * 1024


def _require(condition):
    if not condition:
        raise AdmissionRejected('invalid credential domain')


def _accounts(rows):
    from history_admission import FORK_PREFIX
    _require(type(rows) is list and 1 <= len(rows) <= 64)
    accounts, floors = {}, {}
    remaining = _MAX
    for row in rows:
        _require(type(row) is dict and set(row) == {'principal', 'genesis', 'entries', 'headFloor'})
        owner, floor = row['principal'], row['headFloor']
        _require(isinstance(owner, str) and _KEY.fullmatch(owner) and owner not in accounts)
        _require(floor is None or (type(floor) is int and floor >= 0))
        _require(type(row['entries']) is list)
        records = []
        for raw in [row['genesis'], *row['entries']]:
            _require(isinstance(raw, str) and raw)
            value = base64.b64decode(raw, validate=True)
            remaining -= len(value)
            _require(remaining >= 0 and not value.startswith(FORK_PREFIX))
            records.append(value)
        accounts[owner] = HistorySnapshot(owner, records[0], tuple(records[1:]))
        floors[owner] = floor or 0
    return accounts, floors


def _resolve(accounts, credential, at, trust):
    from history_admission import HistoryAdmission, _record, _peer_inputs
    principal = next(iter(accounts))
    account = accounts[principal]
    verifier = HistoryAdmission(None, grant_for=lambda _: None, trust_at=lambda _: trust)
    return json.loads(verifier._run_verifier(
        principal, at, genesis=_record(account.genesis), entries=[_record(v) for v in account.entries],
        peers=_peer_inputs(principal, accounts), credentialLookup=credential, credentialClaims=True),
        object_pairs_hook=_unique)


def enrollment_lookup(credential, tenant):
    """Use Auth's exact issuer account index. Never accept a browser-selected partition."""
    issuer = os.environ.get('S3RCH_ACL_ENROLLMENT_ISSUER')
    if not issuer:
        return {}
    _require(isinstance(credential, dict) and credential.get('kind') == 'oidc'
             and credential.get('iss') == issuer and credential.get('tenant') == tenant
             and isinstance(credential.get('sub'), str) and credential['sub'])
    fields = ['s3rch-sea-v1', tenant, issuer, 's3rch-web', credential['sub']]
    return {'account': hashlib.sha256(json.dumps(fields, separators=(',', ':')).encode()).hexdigest()}


class IssuerCredentials:
    production_ready = True

    def __init__(self, tenant, source, policy_at):
        self.tenant, self.source, self.policy_at = tenant, source, policy_at
        url = httpx.URL(os.getenv('PLANE_ACL_CREDENTIAL_ORIGIN') or os.getenv('HYPERMESH_PLANE_URL') or os.getenv('PLANE_SERVICE_URL') or '')
        token = os.getenv('PLANE_ACL_CREDENTIAL_TOKEN', '').strip()
        _require(token and url.scheme == 'https' and url.host and url.path == '/'
                 and not url.userinfo and not url.query and not url.fragment)
        self.store = httpx.Client(base_url=url.join('/api/v1/hypermesh/internal/acl/credential-source/'),
            headers={'Authorization': 'Bearer ' + token, 'Accept-Encoding': 'identity'},
            timeout=2, trust_env=False, follow_redirects=False)

    def _request(self, operation, scope, **values):
        try:
            with self.store.stream('POST', operation, json={**scope, **values}) as response:
                if response.status_code == 409:
                    raise HistoryConflict('credential domain changed')
                if response.status_code != 200 or response.headers.get('content-encoding', 'identity') != 'identity':
                    raise RuntimeError('credential domain unavailable')
                data = bytearray()
                for chunk in response.iter_bytes():
                    _require(len(data) + len(chunk) <= 2 * _MAX)
                    data.extend(chunk)
        except httpx.HTTPError:
            raise RuntimeError('credential domain unavailable') from None
        result = json.loads(data, object_pairs_hook=_unique)
        _require(type(result) is dict and type(result.get('version')) is int and result['version'] == 1)
        _require(type(result.get('evaluatedAt')) is int and all(result.get(k) == v for k, v in scope.items()))
        digest = result.get('authorityDigest')
        _require(isinstance(digest, str) and re.fullmatch('[a-f0-9]{64}', digest))
        return result

    def read(self, credential, at, cancel):
        return self.read_bound(credential, at, cancel)[0]

    def read_bound(self, credential, at, cancel, *, expires=None):
        if type(at) is not int or (expires is None and at != int(time.time())):
            raise HistoryConflict('credential request expired')
        policy = self.policy_at(at)

        if expires is not None:
            lookup_deadline = min(at + 10, policy['until'], expires)

        def guard():
            cancel()
            now = int(time.time())
            valid = now == at if expires is None else at <= now < lookup_deadline
            if not valid or self.policy_at(now) != policy:
                raise HistoryConflict('credential request expired')

        scope = dict(tenant=self.tenant, source=self.source, evaluatedAt=at)
        guard()
        lookup = enrollment_lookup(credential, self.tenant)
        if expires is not None:
            lookup['deadline'] = lookup_deadline
        result = self._request('read', scope, **lookup)
        guard()
        accounts, floors = _accounts(result.get('accounts'))
        claims = _resolve(accounts, credential, at, policy['trust'])
        _require(type(claims) is dict and set(claims) == {'heads', 'principal', 'currentKey'})
        heads = claims['heads']
        _require(type(heads) is dict and heads.keys() == accounts.keys())
        _require(all(type(seq) is int and seq >= floors[p] for p, seq in heads.items()))
        _require(isinstance(claims['principal'], str) and claims['principal'] in accounts)
        _require(isinstance(claims['currentKey'], str) and _KEY.fullmatch(claims['currentKey']))
        guard()
        observed = self._request('observe', scope, authorityDigest=result['authorityDigest'], heads=heads, **lookup)
        guard()
        return dict(version=1, **scope, credential=credential,
                    principal=claims['principal'], currentKey=claims['currentKey']), observed['authorityDigest'], policy
