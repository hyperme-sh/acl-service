"""Owner admission around native device-transfer reads and their worker guards."""
import json
import os
from fastapi import Depends, HTTPException, Request
from jwt import InvalidTokenError
from auth_service.deps import bearer_access_token, get_access_token_claims
from controlplane_identity.nightly import current_binding, require_original_run, require
from controlplane_identity.nightly_http import Authority, RunMiddleware
from acl_service.wallet_journal import WalletJournalMiddleware

PATH = '/api/v1/acl/sociacl/device-transfer/'
MEDIA = '/api/v1/acl/sociacl/media/'
MEDIA_PATHS = {('POST', MEDIA + action) for action in (
    'allocate', 'read-wrap', 'owner/catalog', 'owner/view', 'owner/mutate',
    'owner/publish-wrap', 'owner/registration', 'owner/delete-view', 'owner/delete', 'owner/cleanup',
)}
CONTACT_PATHS = {('POST', '/api/v1/acl/sociacl/contacts/' + action) for action in ('config', 'read', 'write')}
CONTROL = '/api/v1/acl/internal/nightly-run'


async def verified_claims(token=Depends(bearer_access_token), request: Request = None):
    from auth_service import deps as native_auth
    claims = await native_auth.get_access_token_claims(token)
    try:
        require_original_run(claims)
    except (ValueError, InvalidTokenError):
        raise HTTPException(403, 'Transfer authority refused') from None
    if claims.get('azp') == 's3rch-web':
        if request is None or current_binding() is not None:
            raise HTTPException(403, 'Browser authority refused')
        from acl_service.browser import bind
        return await bind(request, claims)
    return claims


def install(app):
    # Cover native Auth introspection as well as shared JWT verification.
    app.dependency_overrides[get_access_token_claims] = verified_claims
    raw = os.environ.get('ACL_NIGHTLY_RUN_CONFIG')
    if raw is None:
        return
    require(len(raw.encode()) <= 65536)
    authority = Authority(json.loads(raw), 'acl')
    signup_paths = {
        ('POST', f'/api/v1/acl/sociacl/statements/{scope}/{action}')
        for (_, _, scope), binding in (getattr(app.state, "statement_bindings", None) or {}).items() if binding.test_signup
        for action in ('test-signup', 'test-signup-actor')
    }
    app.add_middleware(RunMiddleware, authority=authority,
        paths={('POST', PATH + action) for action in ('state', 'current', 'wallet-state', 'wallet-current')}
        | MEDIA_PATHS | CONTACT_PATHS | signup_paths, control_path=CONTROL)
    app.add_middleware(WalletJournalMiddleware, key=authority.config['controllerKey'],
                       scope=authority.config['scopes'].get('s3rch-device-transfer'))


def check_scope(tenant, subject, scope=None):
    binding = current_binding()
    if binding is None:
        return
    admitted = binding['scope']
    require(str(tenant) == admitted['tenant'] and (binding.get('wallet_journal') is True or subject == admitted['subject']))
    if scope is not None:
        require(scope['tenant'] == admitted['tenant'])
        require(all(scope[key] in admitted['origins'] for key in ('sourceOrigin', 'destinationOrigin')))


def check_media_scope(tenant, subject):
    binding = current_binding()
    if binding is None:
        return
    try:
        require(binding['scope']['suite'] == 'portal-device-transfer')
        check_scope(tenant, subject)
    except (ValueError, InvalidTokenError):
        raise HTTPException(403, 'Media run authority refused') from None
