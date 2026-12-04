"""Read-only, subject-bound transfer authority. Never accepts secret key bytes."""
import asyncio
import json
import threading
import subprocess
from uuid import UUID
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from auth_service.schemas import AuthMeResponse
from controlplane_identity.nightly import current_binding
from acl_service.deps import get_current_user, require_matched_tenant
from acl_service.domain.device_transfer import request_value, wallet_request_value
from acl_service.wallet_journal import require_wallet_journal_active
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.interfaces.api.contact_routes import connected_result
from acl_service.interfaces.api.private_wrap_routes import PRIVATE, refused
from acl_service.interfaces.api.signed_store_routes import _unique_fields, _invalid_constant
from acl_service.nightly import check_scope

router = APIRouter(prefix='/acl/sociacl/device-transfer', tags=['SociACL'])


@router.post('/{action}')
async def device_transfer(action: str, request: Request,
    tenant: UUID = Depends(require_matched_tenant), user: AuthMeResponse = Depends(get_current_user)):
    wallet = action in ('wallet-state', 'wallet-current')
    operation = action.removeprefix('wallet-') if wallet else action
    if operation not in ('state','current'): raise refused(404, 'Unknown transfer operation')
    check_scope(tenant, user.sub)
    permission = 'acl:identity:transfer:wallet' if wallet else 'acl:identity:transfer'
    run = current_binding()
    journal = run is not None and run.get('wallet_journal') is True
    if permission not in user.scopes and not (wallet and journal and 'acl:statements:test-signup' in user.scopes):
        raise refused(403, 'Transfer refused')
    bindings = request.app.state.device_transfer_bindings
    if bindings is None: raise refused(503, 'Transfer unavailable')
    binding = bindings.get((tenant, user.sub))
    if binding is None or wallet != (binding.principal is None): raise refused(403, 'Transfer refused')
    if not request.app.state.rate_limiter.allow(tenant, user.sub): raise refused(429, 'Transfer rate exceeded')
    slots = request.app.state.device_transfer_slots
    if slots.locked(): raise refused(429, 'Transfer busy')
    await slots.acquire()
    stopped, work = threading.Event(), None
    def guard():
        if stopped.is_set(): raise HistoryConflict('transfer request expired')
        require_wallet_journal_active()
        check_scope(tenant, user.sub)
    try:
        async with asyncio.timeout(12):
            if (request.headers.get('content-type','').split(';')[0].strip().lower() != 'application/json'
                    or request.headers.get('content-encoding','identity') != 'identity'):
                raise refused(415, 'Expected uncompressed JSON')
            data = bytearray()
            maximum = 40000 if wallet else 4096
            async for chunk in request.stream():
                if len(data) + len(chunk) > maximum: raise refused(413, 'Transfer request too large')
                data.extend(chunk)
            try:
                body = json.loads(data.decode('utf-8'), object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)
                if wallet:
                    (scope, identity, transfer, revision), wallet_proof = wallet_request_value(operation, body)
                else:
                    scope, identity, transfer, revision = request_value(operation, body)
                    wallet_proof = None
            except (ValueError, TypeError, RecursionError): raise refused(400, 'Invalid transfer request') from None
            if scope['tenant'] != str(tenant) or (not wallet and identity['principal'] != binding.principal):
                raise refused(403, 'Transfer refused')
            check_scope(tenant, user.sub, scope)
            options = {'wallet_proof': wallet_proof} if wallet else {}
            if wallet and journal:
                options['run_owner'] = {key: run[key] for key in ('run', 'generation')}
            work = asyncio.create_task(asyncio.to_thread(binding.source.read,
                identity['principal'], scope, identity, transfer, revision, guard, **options))
            result = await connected_result(request, work, stopped)
            return JSONResponse(result, headers=PRIVATE)
    except AdmissionRejected: raise refused(403, 'Transfer refused') from None
    except HistoryConflict: raise refused(409, 'Transfer changed') from None
    except (TimeoutError, OSError, RuntimeError, ValueError, subprocess.SubprocessError): raise refused(503, 'Transfer unavailable') from None
    finally:
        stopped.set()
        if work is not None and not work.done():
            def finished(task):
                if not task.cancelled(): task.exception()
                slots.release()
            work.add_done_callback(finished)
        else: slots.release()
