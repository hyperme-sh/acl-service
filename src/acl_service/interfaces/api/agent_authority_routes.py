"""Service-only current Squad delegation resolution for Auth."""
import asyncio
import json
import re
from acl_service.service_access import require_service
import subprocess
import threading
from uuid import UUID

from auth_service.deps import get_access_token_claims
from auth_service.schemas import AuthMeResponse
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from acl_service.deps import get_current_user, require_matched_tenant
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure import agent_authority
from acl_service.interfaces.api.contact_routes import connected_result
from acl_service.interfaces.api.private_wrap_routes import PRIVATE, refused
from acl_service.interfaces.api.signed_store_routes import _unique_fields, _invalid_constant
from acl_service.nightly import check_scope

router = APIRouter(prefix="/acl/sociacl/agent-authority", tags=["SociACL"])


squad_router = APIRouter(prefix="/internal/plane", tags=["SociACL"])


async def _body(request):
    if (request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json"
            or request.headers.get("content-encoding", "identity") != "identity"):
        raise refused(415, "Expected uncompressed JSON")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 1024:
            raise refused(413, "Agent request too large")
        raw.extend(chunk)
    try:
        body = json.loads(raw.decode(), object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)
        if (type(body) is not dict or set(body) != {"forum", "delegationId"}
                or not agent_authority.FORUM.fullmatch(body["forum"])
                or not re.fullmatch("[a-f0-9]{64}", body["delegationId"])):
            raise ValueError()
        return body
    except (TypeError, ValueError, RecursionError):
        raise refused(400, "Invalid agent request") from None


@router.post("/read")
async def read(request: Request, tenant: UUID = Depends(require_matched_tenant),
               user: AuthMeResponse = Depends(get_current_user), claims: dict = Depends(get_access_token_claims)):
    if (claims.get("azp") != "controlplane-api-key" or claims.get("spanopticon_auth") != "api_key"
            or "acl:delegations:read" not in user.scopes):
        raise refused(403, "Agent authority refused")
    return await _lookup(request, tenant, user.sub, None)


@squad_router.post("/{scope}/snapshot")
async def snapshot(scope: str, request: Request):
    from acl_service.staged_identity import PLANE_SUBJECT, TEST_TENANT
    if (request.headers.getlist("x-tenant-id") != [TEST_TENANT]
            or any(h in request.headers for h in ("x-api-key", "origin", "cookie"))):
        raise refused(403, "Agent authority refused")
    return await _lookup(request, UUID(TEST_TENANT), PLANE_SUBJECT, scope)


async def _lookup(request, tenant, subject, scope):
    check_scope(tenant, subject)
    state = request.app.state
    # Limit verification work per connecting peer, never by an unverified claim.
    bucket = subject
    if scope is not None:
        peer = request.client.host if request.client else "unknown"
        bucket = f"squad-preauth:{peer}"
    if not state.rate_limiter.allow(tenant, bucket) or state.agent_authority_slots.locked():
        raise refused(429, "Agent authority busy")
    await state.agent_authority_slots.acquire()
    stopped, work = threading.Event(), None

    def guard():
        if stopped.is_set():
            raise HistoryConflict("Request expired")
        check_scope(tenant, subject)

    try:
        async with asyncio.timeout(4):
            if scope is not None:
                work = asyncio.create_task(asyncio.to_thread(
                    require_service, request, "svc-plane", "acl", "acl.squad.lookup"
                ))
                await asyncio.shield(work)
                if not state.rate_limiter.allow(tenant, subject):
                    raise refused(429, "Agent authority busy")
            selector = await _body(request)
            if scope is None:
                config = agent_authority.binding(state.credential_bindings, tenant, subject)
            else:
                config = agent_authority.squad_binding(state.credential_bindings, tenant, subject, scope, selector)
            work = asyncio.create_task(asyncio.to_thread(agent_authority.resolve, config, selector, guard))
            result = await connected_result(request, work, stopped)
            return JSONResponse(result, headers=PRIVATE)
    except AdmissionRejected:
        raise refused(403, "Agent authority refused") from None
    except HistoryConflict:
        raise refused(409, "Agent authority changed") from None
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        raise refused(503, "Agent authority unavailable") from None
    finally:
        stopped.set()
        if work and not work.done():
            def finished(task):
                if not task.cancelled():
                    task.exception()
                state.agent_authority_slots.release()
            work.add_done_callback(finished)
        else:
            state.agent_authority_slots.release()
