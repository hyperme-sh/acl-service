"""Tenant-bound contact document transport; callers never select a source."""
import asyncio
import base64
import json
import threading
from contextlib import nullcontext
from dataclasses import dataclass
from uuid import UUID

from auth_service.schemas import AuthMeResponse
from controlplane_identity.nightly import current_binding
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from acl_service.deps import get_current_user, require_matched_tenant
from acl_service.wallet_journal import require_wallet_journal_active
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.infrastructure.contact_journal import LIMITS, PRINCIPAL
from acl_service.interfaces.api.signed_store_routes import _unique_fields, _invalid_constant

router = APIRouter(prefix='/acl/sociacl/contacts', tags=['SociACL'])


@dataclass(frozen=True)
class ContactBinding:
    principal: str | None
    source: object
    signup_scope: str | None = None


async def connected_result(request, work, stopped):
    async def disconnected():
        while not await request.is_disconnected():
            await asyncio.sleep(0.05)
        stopped.set()
    monitor=asyncio.create_task(disconnected())
    try:
        done,_=await asyncio.wait((work,monitor),return_when=asyncio.FIRST_COMPLETED)
        if monitor in done:raise TimeoutError('Contact requester disconnected')
        return await asyncio.shield(work)
    finally:
        monitor.cancel()
        await asyncio.gather(monitor,return_exceptions=True)


@router.post('/{operation}')
async def contact_operation(operation: str, request: Request,
    tenant: UUID = Depends(require_matched_tenant), user: AuthMeResponse = Depends(get_current_user)):
    if operation not in ('read','write','config'):
        raise HTTPException(404,'Unknown contact operation')
    browser = getattr(request.state, 'browser', None)
    if browser is not None:
        from acl_service.infrastructure.browser_contacts import PlaneContacts
        if browser.tenant != tenant or browser.subject != user.sub:
            raise HTTPException(403, 'Contact source refused')
        binding = ContactBinding(browser.principal, PlaneContacts(browser))
    else:
        bindings = request.app.state.contact_bindings
        if bindings is None:
            raise HTTPException(503,'Contact source unavailable')
        binding = bindings.get((tenant,user.sub))
    if binding is None:
        raise HTTPException(403,'Contact source refused')
    run = current_binding()
    scoped = binding.principal is None
    if scoped and (run is None or run['scope']['suite'] != 's3rch-device-transfer' or
                   run['scope']['tenant'] != str(tenant) or not (
                       'acl:identity:contacts:run' in user.scopes or (run.get('wallet_journal') is True
                       and 'acl:statements:test-signup' in user.scopes))):
        raise HTTPException(403, 'Contact source refused')
    if not request.app.state.rate_limiter.allow(tenant,user.sub):
        raise HTTPException(429,'Rate limit exceeded')
    slots = request.app.state.contact_slots
    if slots.locked():
        raise HTTPException(429,'Contact source busy')
    await slots.acquire()
    stopped, work = threading.Event(), None
    def guard():
        if stopped.is_set(): raise HistoryConflict('contact request expired')
        require_wallet_journal_active()
    try:
        async with asyncio.timeout(1.5):
            if (request.headers.get('content-type','').split(';')[0].strip().lower() != 'application/json'
                    or request.headers.get('content-encoding','identity') != 'identity'):
                raise HTTPException(415,'Expected uncompressed JSON')
            data = bytearray()
            async for chunk in request.stream():
                if len(data)+len(chunk)>1400000: raise HTTPException(413,'Contact request too large')
                data.extend(chunk)
            try:
                body = json.loads(data.decode('utf-8'),object_pairs_hook=_unique_fields,parse_constant=_invalid_constant)
                fields = {'evaluatedAt'} if operation=='config' else {'owner','kind','evaluatedAt'} | ({'revision','payload','signature','fence'} if operation=='write' else set())
                if scoped:
                    fields.add('reader')
                if (type(body) is not dict or set(body)!=fields or type(body['evaluatedAt']) is not int
                        or body['evaluatedAt']<0):
                    raise ValueError()
                if operation!='config' and (type(body['owner']) is not str
                        or PRINCIPAL.fullmatch(body['owner']) is None or type(body['kind']) is not str or body['kind'] not in LIMITS):
                    raise ValueError()
                if operation=='write':
                    if (type(body['fence']) is not str or len(body['fence'])!=64 or any(c not in '0123456789abcdef' for c in body['fence'])
                            or type(body['revision']) is not int or not 0<=body['revision']<9007199254740991
                            or type(body['payload']) is not str or type(body['signature']) is not str or len(body['signature'])>128):
                        raise ValueError()
                    payload=base64.b64decode(body['payload'],validate=True)
                    low,high=LIMITS[body['kind']]
                    if base64.b64encode(payload).decode()!=body['payload'] or not low<=len(payload)<=high:raise ValueError()
            except (ValueError,TypeError,RecursionError) as exc:
                raise HTTPException(400,'Invalid contact request') from exc
            reader = binding.principal
            authority = nullcontext((None, None))
            if scoped:
                reader = body['reader']
                if type(reader) is not str or PRINCIPAL.fullmatch(reader) is None or not binding.signup_scope:
                    raise HTTPException(403, 'Contact actor refused')
                candidates = {
                    id(item.source): item.source
                    for (source_tenant, _, scope), item in (request.app.state.statement_bindings or {}).items()
                    if source_tenant == tenant and scope == binding.signup_scope and item.test_signup
                }
                if len(candidates) != 1:
                    raise HTTPException(503, 'Contact enrollment unavailable')
                registry = next(iter(candidates.values()))
                owner_run = {key: run[key] for key in ('run', 'generation')}
                authority = registry.test_signup_authority(binding.signup_scope, owner_run, guard)

            def run_operation():
                with authority as (actors, trust):
                    options = {}
                    if scoped:
                        if reader not in actors or body.get('owner', reader) not in actors or trust is None:
                            raise AdmissionRejected('Contact actor refused')
                        options.update(run_actors=actors, run_trust=trust)
                    if operation == 'config':
                        return binding.source.configuration(str(tenant), reader, body['evaluatedAt'], guard, **options)
                    args = (str(tenant), reader, body['owner'], body['kind'], body['evaluatedAt'])
                    if operation == 'read':
                        return binding.source.read(*args, guard, **options)
                    return binding.source.write(*args, body['revision'], payload, body['signature'], body['fence'], guard, **options)

            work = asyncio.create_task(asyncio.to_thread(run_operation))
            result=await connected_result(request,work,stopped)
            return JSONResponse(result,headers={'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'})
    except AdmissionRejected as exc:raise HTTPException(403,'Contact source refused') from exc
    except HistoryConflict as exc:raise HTTPException(409,'Contact state changed') from exc
    except RuntimeError as exc:raise HTTPException(503,'Contact source unavailable') from exc
    except TimeoutError as exc:raise HTTPException(503,'Contact source timed out') from exc
    finally:
        stopped.set()
        if work is not None and not work.done():
            def finished(task):
                if not task.cancelled():task.exception()
                slots.release()
            work.add_done_callback(finished)
        else:slots.release()
