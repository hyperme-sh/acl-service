"""Public signed network history and request-time recovery cancellation."""
import asyncio
import base64
from functools import partial
import json
import os
import re

from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from acl_service.deps import get_current_user
from auth_service.schemas import AuthMeResponse

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.domain.network_history import NetworkHistory, NetworkHistoryUnavailable, NetworkNotEnrolled
from acl_service.infrastructure.network_cancel_authority import authorize_cancel
from acl_service.infrastructure.network_history_store import NetworkHistoryStore
from acl_service.interfaces.api.signed_store_routes import _unique_fields, _invalid_constant

router = APIRouter(prefix="/acl/networks", tags=["Network history"])
PRINCIPAL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}")
ROUTE_METHODS = {"recovery": "GET", "founder": "GET", "genesis": "PUT", "records": "POST"}


def is_network_history_path(path, method):
    prefix = "/api/v1/acl/networks/"
    if not path.startswith(prefix):
        return False
    network, _, suffix = path[len(prefix):].rpartition("/")
    return ROUTE_METHODS.get(suffix) == method and PRINCIPAL.fullmatch(network) is not None


def valid_founder_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{64}\.[A-Za-z0-9_-]{64}", value):
        return False
    x, y = value.split(".")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP384R1(), b"\x04" + base64.urlsafe_b64decode(x) + base64.urlsafe_b64decode(y),
        )
    except ValueError:
        return False
    return True


def load_network_history(engine):
    founders = json.loads(os.environ.get("ACL_NETWORK_FOUNDERS", "{}"), object_pairs_hook=_unique_fields)
    if not isinstance(founders, dict) or any(
        not PRINCIPAL.fullmatch(network)
        or not valid_founder_key(key)
        for network, key in founders.items()
    ):
        raise ValueError("Expected network principals and founding public keys")
    return NetworkHistory(NetworkHistoryStore(engine), founders)


def attach_network_history(app, engine):
    """Register the network routes on a composed ACL application."""
    app.state.network_history = load_network_history(engine)
    register_network_routes(app)


def register_network_routes(app):
    # Keep a public read from consuming the capacity used for an admin cancel.
    app.state.network_read_slots = asyncio.Semaphore(1)
    app.state.network_write_slots = asyncio.Semaphore(1)
    app.state.network_genesis_uploads = asyncio.Semaphore(2)
    app.state.network_record_uploads = asyncio.Semaphore(8)
    app.state.network_upload_subjects = set()
    app.state.network_admin_checks = asyncio.Semaphore(4)
    app.state.network_check_subjects = set()
    app.state.network_cancel_slots = asyncio.Semaphore(2)
    app.state.network_cancel_networks = set()
    app.state.network_cancel_subjects = set()
    app.state.network_cancel_attempts = set()
    app.include_router(router, prefix="/api/v1")


async def _record(request, slots, *, subject=None):
    subjects = request.app.state.network_upload_subjects
    if slots.locked() or (subject is not None and subject in subjects):
        raise HTTPException(429, "Network record upload busy", headers={"Retry-After": "1"})
    async with slots:
        if subject is not None:
            subjects.add(subject)
        try:
            return await _read_record(request)
        finally:
            if subject is not None:
                subjects.discard(subject)


async def _read_record(request):
    if (request.headers.get("content-type", "").split(";")[0].strip() != "application/json"
            or request.headers.get("content-encoding", "identity") != "identity"):
        raise HTTPException(415, "Expected uncompressed JSON")
    body = bytearray()
    try:
        async with asyncio.timeout(5):
            async for chunk in request.stream():
                if len(body) + len(chunk) > 256 * 1024:
                    raise HTTPException(413, "Network record too large")
                body.extend(chunk)
    except TimeoutError:
        raise HTTPException(408, "Network record upload timed out") from None
    try:
        payload = json.loads(body.decode("utf8"), object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)
        if isinstance(payload, dict) and set(payload) == {"record"} and isinstance(payload["record"], dict):
            return payload["record"]
    except (ValueError, RecursionError):
        raise HTTPException(422, "Invalid network JSON") from None
    raise HTTPException(422, "Expected one signed network record")


def _source(principal, request):
    if not PRINCIPAL.fullmatch(principal):
        raise HTTPException(404, "Unknown network")
    return request.app.state.network_history


async def _run(slots, call, *args, reservations=(), after_release=None):
    if slots.locked() or any(key in active for active, key in reservations):
        raise HTTPException(429, "Network history busy", headers={"Retry-After": "1"})
    await slots.acquire()
    for active, key in reservations:
        active.add(key)

    def release():
        for active, key in reservations:
            active.discard(key)
        slots.release()
        if after_release is not None:
            after_release()

    def finished(task):
        if not task.cancelled():
            task.exception()
        release()
    try:
        work = asyncio.create_task(asyncio.to_thread(call, *args))
    except BaseException:
        release()
        raise
    work.add_done_callback(finished)
    try:
        body = await asyncio.shield(work)
    except NetworkNotEnrolled:
        raise HTTPException(404, "Network genesis unavailable") from None
    except PermissionError:
        raise HTTPException(403, "Current network admin required") from None
    except HistoryConflict:
        raise HTTPException(409, "Refresh the network history") from None
    except AdmissionRejected:
        raise HTTPException(422, "Invalid network history") from None
    except (NetworkHistoryUnavailable, SQLAlchemyError):
        raise HTTPException(503, "Network history unavailable") from None
    return body


async def _response(request, call, *args):
    state = request.app.state
    slots = state.network_read_slots if request.method == "GET" else state.network_write_slots
    body = await _run(slots, call, *args)
    return JSONResponse(body, headers={"Cache-Control": "no-store"})


@router.get("/{principal:path}/founder")
async def founder(principal: str, request: Request):
    return await _response(request, _source(principal, request).founder, principal)


@router.get("/{principal:path}/recovery")
async def recovery(principal: str, request: Request):
    return await _response(request, _source(principal, request).current, principal)


@router.put("/{principal:path}/genesis")
async def genesis(principal: str, request: Request):
    source = _source(principal, request)
    return await _response(request, source.enroll, principal, await _record(request, request.app.state.network_genesis_uploads))


@router.post("/{principal:path}/records")
async def admit(principal: str, request: Request, actor: AuthMeResponse = Depends(get_current_user)):
    source = _source(principal, request)
    check = partial(authorize_cancel, os.environ.get("ACL_MEMBERSHIP_USER_ORIGIN", ""), request.headers.get("authorization"))
    record = await _record(request, request.app.state.network_record_uploads, subject=actor.sub)
    if record.get("kind") == "network-cancel":
        subject = record.get("subject")
        if not subject or subject != actor.sub or not request.headers.get("authorization"):
            raise HTTPException(403, "Authenticated network admin required")
        # Only a currently authorized caller can occupy the reserved cancellation worker.
        # Admission rechecks membership under the journal lock before committing.
        await _run(request.app.state.network_admin_checks, check, principal, subject,
                   reservations=((request.app.state.network_check_subjects, actor.sub),))
        state = request.app.state
        attempt = (principal, actor.sub)
        if attempt in state.network_cancel_attempts:
            raise HTTPException(429, "Cancellation already attempted", headers={"Retry-After": "1"})
        # An admin or a network can use one of the two reserved workers. Keep the
        # reservations through completion even when the submitting client disconnects.
        def start_cooldown():
            state.network_cancel_attempts.add(attempt)
            asyncio.get_running_loop().call_later(1, state.network_cancel_attempts.discard, attempt)

        body = await _run(state.network_cancel_slots, source.append, principal, record, check,
                          reservations=((state.network_cancel_networks, principal),
                                        (state.network_cancel_subjects, actor.sub)),
                          after_release=start_cooldown)
        return JSONResponse(body, headers={"Cache-Control": "no-store"})
    return await _response(request, source.append, principal, record, check)
