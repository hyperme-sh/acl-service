"""Private credential lookup in a service-selected authority domain."""
import asyncio
import json
import os
import re
import secrets
import threading
import subprocess
from uuid import UUID
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from auth_service.schemas import AuthMeResponse
from acl_service.deps import get_current_user, require_matched_tenant
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.interfaces.api.contact_routes import connected_result
from acl_service.interfaces.api.private_wrap_routes import PRIVATE, refused
from acl_service.interfaces.api.signed_store_routes import _unique_fields, _invalid_constant
from acl_service.nightly import check_scope

router = APIRouter(prefix='/acl/sociacl/credential-source', tags=['SociACL'])


@router.post('/read')
async def credential(request: Request,
    tenant: UUID = Depends(require_matched_tenant), user: AuthMeResponse = Depends(get_current_user)):
    check_scope(tenant, user.sub)
    if 'acl:identity:credential-source' not in user.scopes: raise refused(403, 'Credential refused')
    return await lookup(request, tenant, user.sub)


issuer_router = APIRouter()


@issuer_router.post('/internal/issuer/credential', include_in_schema=False)
async def issuer_credential(request: Request):
    """Dedicated private TEST issuer credential, scoped to a single read operation."""
    from controlplane_api.config import settings
    expected = os.getenv('S3RCH_TEST_ISSUER_LOOKUP_KEY', '')
    keys = request.headers.getlist('x-api-key')
    tenant = os.getenv('S3RCH_SPANOPTICON_TENANT_ID')
    subject = os.getenv('S3RCH_ACL_ISSUER_SUBJECT')
    if (tenant != 'afee9b29-1706-5590-bbbf-e58df8945ac0' or subject != 'test-s3rch-keycloak'
            or settings.keycloak_issuer != 'https://auth.test.hyperme.sh/realms/controlplane'
            or request.headers.getlist('x-tenant-id') != [tenant]
            or any(h in request.headers for h in ('authorization', 'origin', 'cookie'))
            or len(keys) != 1 or not re.fullmatch('[0-9a-f]{64}', expected)
            or not secrets.compare_digest(keys[0].encode(), expected.encode())):
        raise refused(403, 'Credential refused')
    check_scope(UUID(tenant), subject)
    return await lookup(request, UUID(tenant), subject, issuer=settings.keycloak_issuer)


async def lookup(request, tenant, subject, *, issuer=None):
    bindings = request.app.state.credential_bindings
    if bindings is None: raise refused(503, 'Credential unavailable')
    binding = bindings.get((tenant, subject))
    if binding is None: raise refused(403, 'Credential refused')
    if not request.app.state.rate_limiter.allow(tenant, subject): raise refused(429, 'Credential rate exceeded')
    slots = request.app.state.credential_slots
    if slots.locked(): raise refused(429, 'Credential busy')
    await slots.acquire()
    stopped, work = threading.Event(), None
    def guard():
        if stopped.is_set(): raise HistoryConflict('credential request expired')
        check_scope(tenant, subject)
    try:
        async with asyncio.timeout(12):
            if (request.headers.get('content-type','').split(';')[0].strip().lower() != 'application/json'
                    or request.headers.get('content-encoding','identity') != 'identity'):
                raise refused(415, 'Expected uncompressed JSON')
            data = bytearray()
            async for chunk in request.stream():
                if len(data) + len(chunk) > 4096: raise refused(413, 'Credential request too large')
                data.extend(chunk)
            try:
                body = json.loads(data.decode('utf-8'), object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)
                if type(body) is not dict or set(body) != {'credential', 'evaluatedAt'} or type(body['credential']) is not dict or type(body['evaluatedAt']) is not int:
                    raise ValueError('invalid credential request')
            except (ValueError, TypeError, RecursionError): raise refused(400, 'Invalid credential request') from None
            if issuer is not None:
                credential = body['credential']
                if (type(credential) is not dict or set(credential) != {'kind', 'iss', 'tenant', 'sub'}
                        or credential['kind'] != 'oidc' or credential['iss'] != issuer
                        or credential['tenant'] != str(tenant)):
                    raise refused(403, 'Credential refused')
            if not getattr(binding.source, 'production_ready', False):
                raise refused(503, 'Credential unavailable')
            work = asyncio.create_task(asyncio.to_thread(binding.source.read, body['credential'], body['evaluatedAt'], guard))
            result = await connected_result(request, work, stopped)
            return JSONResponse(result, headers=PRIVATE)
    except AdmissionRejected: raise refused(403, 'Credential refused') from None
    except HistoryConflict: raise refused(409, 'Credential changed') from None
    except (TimeoutError, OSError, RuntimeError, ValueError, subprocess.SubprocessError): raise refused(503, 'Credential unavailable') from None
    finally:
        stopped.set()
        if work is not None and not work.done():
            def finished(task):
                if not task.cancelled(): task.exception()
                slots.release()
            work.add_done_callback(finished)
        else: slots.release()
