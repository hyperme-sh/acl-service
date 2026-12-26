"""Browser-only signed vault operations."""
import asyncio
import json
import os
import re
from uuid import UUID

import httpx
from anyio import to_thread
from auth_service.schemas import AuthMeResponse
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from acl_service.deps import get_current_user, require_matched_tenant
from acl_service.domain.browser_vault import HEX, admit
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure import vault_storage
from acl_service.infrastructure.issuer_credentials import _KEY
from acl_service.infrastructure.statement_bindings import _unique

router = APIRouter(prefix='/acl/sociacl', tags=['SociACL'])
LIMIT = 12 * 1024 * 1024


def _policy(tenant):
    try:
        policy = json.loads(os.environ['S3RCH_ACL_VAULT_POLICY'], object_pairs_hook=_unique)
        origin, owners = policy['origin'], policy['owners']
        if (policy.keys() != {'tenant', 'origin', 'owners'} or policy['tenant'] != str(tenant)
                or not re.fullmatch(r'https://[a-z0-9][a-z0-9.-]*', origin)
                or type(owners) is not dict or not owners
                or any(not HEX.fullmatch(k) or not _KEY.fullmatch(v) for k, v in owners.items())):
            raise ValueError()
        return origin, owners
    except (KeyError, ValueError, TypeError, RecursionError):
        raise RuntimeError() from None


def _parse(data, browser, origin, owners):
    # Only two objects and scalar fields are legal. Bound parser allocation
    # before decoding the large ciphertext envelope. No field can contain
    # a literal brace, bracket or comma.
    if b'[' in data or data.count(b'{') != 2 or data.count(b',') != 11:
        raise ValueError()
    body = json.loads(data.decode('utf-8'), object_pairs_hook=_unique)
    return admit(body, browser, origin, owners)


async def _admit(request, browser, origin, owners):
    if browser.principal not in owners.values() or request.headers.getlist('origin') != [origin]:
        raise AdmissionRejected()
    types = request.headers.getlist('content-type')
    if (len(types) != 1 or types[0].split(';')[0] != 'application/json'
            or request.headers.getlist('content-encoding') not in ([], ['identity'])):
        raise HTTPException(415, 'Expected JSON')
    # Reserve one upload per verified owner, including across linked OIDC
    # subjects. Bound aggregate buffering independently of backend capacity.
    uploads = request.app.state.vault_uploads
    if browser.principal in uploads or len(uploads) >= 4:
        raise HTTPException(429, 'Vault upload busy')
    uploads.add(browser.principal)
    try:
        async with asyncio.timeout(10):
            data = bytearray()
            async for chunk in request.stream():
                if len(data) + len(chunk) > LIMIT:
                    raise HTTPException(413, 'Vault request too large')
                data.extend(chunk)
            return await to_thread.run_sync(_parse, data, browser, origin, owners)
    except TimeoutError:
        raise HTTPException(408, 'Vault upload expired') from None
    finally:
        uploads.remove(browser.principal)


async def _handle(request, browser):
    origin, owners = _policy(browser.tenant)
    op = await _admit(request, browser, origin, owners)

    async def authorize():
        if await request.is_disconnected():
            raise ClientDisconnect()
        fresh = await to_thread.run_sync(request.state.refresh_browser)
        if fresh != browser or _policy(browser.tenant) != (origin, owners):
            raise AdmissionRejected()
        op.check_time()

    slots = request.app.state.vault_slots
    if slots.locked():
        raise HTTPException(429, 'Vault busy')
    async with slots:
        result = await vault_storage.execute(browser, op, authorize)
        await authorize()
    return JSONResponse(result, headers={'Cache-Control': 'private, no-store',
                                         'Vary': 'Authorization, Origin', 'X-Content-Type-Options': 'nosniff'})


@router.post('/vault')
async def vault(request: Request, tenant: UUID = Depends(require_matched_tenant),
                user: AuthMeResponse = Depends(get_current_user)):
    browser = getattr(request.state, 'browser', None)
    if browser is None or browser.tenant != tenant or browser.subject != user.sub:
        raise HTTPException(403, 'Vault access refused')
    try:
        async with asyncio.timeout(120):
            return await _handle(request, browser)
    except AdmissionRejected:
        raise HTTPException(403, 'Vault access refused') from None
    except HistoryConflict:
        raise HTTPException(409, 'Vault changed') from None
    except (ValueError, RecursionError, ClientDisconnect):
        raise HTTPException(400, 'Invalid vault operation') from None
    except (OSError, RuntimeError, KeyError, TypeError, httpx.HTTPError, httpx.InvalidURL):
        raise HTTPException(503, 'Vault unavailable') from None
