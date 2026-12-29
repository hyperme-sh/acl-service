"""Bind a verified s3rch-web access token to a fresh Plane credential projection."""
import re
import os
import time
from dataclasses import dataclass, field
from uuid import UUID

from anyio import to_thread
from fastapi import HTTPException
from controlplane_api.config import settings
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure.issuer_credentials import IssuerCredentials, _KEY

CLIENT = 's3rch-web'
SCOPES = {f'acl:{family}:{verb}' for family in ('contacts', 'statements', 'delegations', 'media')
          for verb in ('read', 'write')} | {'acl:vault:read', 'acl:vault:write'}


@dataclass(frozen=True)
class Browser:
    tenant: UUID
    source: str
    subject: str
    principal: str
    current_key: str
    scopes: frozenset[str]
    authority_digest: str
    policy: dict
    policy_at: object
    expires: int
    credentials: object = None
    started_at: int | None = field(default=None, compare=False)

    @property
    def trust(self):
        return self.policy['trust']

    def guard(self, at):
        if type(at) is not int or at != int(time.time()) or at >= self.expires or self.policy_at(at) != self.policy:
            raise HistoryConflict('Browser authority expired')


def _required(path):
    prefix = '/api/v1/acl/sociacl/'
    if not path.startswith(prefix):
        return None
    route = path[len(prefix):]
    if route in ('contacts/config', 'contacts/read', 'contacts/write'):
        return 'acl:contacts:' + ('write' if route.endswith('/write') else 'read')
    if re.fullmatch(r'statements/[A-Za-z0-9_-]{1,128}/(create|rotate)', route):
        return 'acl:statements:write'
    graph = re.fullmatch(r'(statements|delegations)/[A-Za-z0-9_-]{1,128}/(snapshot|append)', route)
    if graph:
        return f'acl:{graph[1]}:' + ('write' if graph[2] == 'append' else 'read')
    if re.fullmatch(r'media/[a-z0-9/-]+', route):
        return 'acl:media:read'
    return None


def _authorized(path, scopes):
    if path == '/api/v1/acl/sociacl/vault':
        # The signed action selects the narrower scope after body admission.
        return bool(scopes & {'acl:vault:read', 'acl:vault:write'})
    return _required(path) in scopes


def _validate(request, claims, tenant, names):
    audience = claims.get('aud')
    scope = claims.get('scope')
    scopes = frozenset(scope.split()) if isinstance(scope, str) else frozenset()
    issuer = (settings.keycloak_issuer or '').rstrip('/')
    if (request.method != 'POST' or request.headers.getlist('x-tenant-id') != [str(tenant)]
            or 'cookie' in request.headers or len(request.headers.getlist('authorization')) != 1
            or any(name in claims and claims[name] != str(tenant) for name in names)
            or claims.get('azp') != CLIENT or claims.get('typ') != 'Bearer' or 'purpose' in claims
            or not issuer or claims.get('iss') != issuer
            or not (audience == CLIENT or isinstance(audience, list) and CLIENT in audience)
            or type(claims.get('exp')) is not int or claims['exp'] <= time.time()
            or not isinstance(claims.get('sub'), str) or not claims['sub'].strip()
            or not all(isinstance(claims.get(k), str) and _KEY.fullmatch(claims[k])
                       for k in ('principal', 'currentKey'))
            or not _authorized(request.url.path, scopes)
            or any(s.startswith('acl:') and s not in SCOPES for s in scopes)):
        raise HTTPException(403, 'Browser authority refused')
    return scopes


def _bind_squad(source, claims, tenant, scopes):
    started = int(time.time())
    try:
        return _resolve(source, claims, tenant, scopes, started)
    except HistoryConflict:
        if int(time.time()) != started + 1:
            raise
        # No journal operation has run. Re-read the complete credential and
        # compare both keys with the verified bearer before granting access.
        return _resolve(source, claims, tenant, scopes, started)


def _resolve(source, claims, tenant, scopes, started=None):
    credential = dict(kind='oidc', iss=claims['iss'], tenant=str(tenant), sub=claims['sub'])
    at = int(time.time())
    projection, digest, policy = source.read_bound(credential, at, lambda: None)
    if (projection['principal'] != claims['principal'] or projection['currentKey'] != claims['currentKey']
            or projection['tenant'] != str(tenant) or projection['credential'] != credential):
        raise AdmissionRejected('Browser authority refused')
    browser = Browser(tenant, projection['source'], claims['sub'], claims['principal'], claims['currentKey'],
                      scopes, digest, policy, source.policy_at, claims['exp'], source, started)
    browser.guard(at)
    return browser


async def bind(request, claims):
    state = request.app.state
    try:
        raw = os.environ['S3RCH_SPANOPTICON_TENANT_ID']
        tenant = UUID(raw)
        if not tenant.int or str(tenant) != raw:
            raise ValueError()
        subject = os.environ['S3RCH_ACL_ISSUER_SUBJECT']
        binding = (state.credential_bindings or {}).get((tenant, subject))
        if not binding or not isinstance(binding.source, IssuerCredentials):
            raise ValueError()
    except (KeyError, ValueError):
        raise HTTPException(503, 'Browser authority unavailable') from None
    names = {'tenant_id', 'https://spanopticon.dev/tenant_id', *settings.auth_tenant_claim_name_list()}
    scopes = _validate(request, claims, tenant, names)
    # Independent from both issuer workers and the downstream collection quota.
    if not state.browser_limiter.allow(tenant, claims['sub']) or state.browser_slots.locked():
        raise HTTPException(429, 'Browser authority busy')
    from acl_service.staged_identity import TEST_ISSUER, TEST_TENANT
    squad = (os.getenv('S3RCH_TEST_SQUAD_CREATION') == 'true' and str(tenant) == TEST_TENANT
             and claims['iss'] == TEST_ISSUER and request.url.path.endswith(('/create', '/append'))
             and '/squad_' in request.url.path)
    async with state.browser_slots:
        try:
            request.state.browser = await to_thread.run_sync(_bind_squad if squad else _resolve, binding.source, claims, tenant, scopes)
        except AdmissionRejected:
            raise HTTPException(403, 'Browser authority refused') from None
        except HistoryConflict:
            raise HTTPException(409, 'Browser authority changed') from None
        except (ValueError, RuntimeError, OSError, KeyError, TypeError, RecursionError):
            raise HTTPException(503, 'Browser authority unavailable') from None
    request.state.refresh_browser = lambda: _resolve(binding.source, claims, tenant, scopes)
    return {**claims, **{name: raw for name in names}}
