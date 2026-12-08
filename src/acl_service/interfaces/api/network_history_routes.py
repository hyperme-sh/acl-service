"""Public signed network history and request-time recovery cancellation."""
import asyncio
from functools import partial
import json
import os
import re

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.domain.network_history import NetworkHistory, NetworkHistoryUnavailable, NetworkNotEnrolled
from acl_service.infrastructure.network_cancel_authority import authorize_cancel
from acl_service.infrastructure.network_history_store import NetworkHistoryStore
from acl_service.interfaces.api.signed_store_routes import _unique_fields, _invalid_constant

router = APIRouter(prefix="/acl/networks", tags=["Network history"])


def load_network_history(engine):
    founders = json.loads(os.environ.get("ACL_NETWORK_FOUNDERS", "{}"), object_pairs_hook=_unique_fields)
    if not isinstance(founders, dict) or any(
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}", network)
        or not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}", key)
        for network, key in founders.items()
    ):
        raise ValueError("Expected network principals and founding public keys")
    return NetworkHistory(NetworkHistoryStore(engine), founders)


def attach_network_history(app, engine):
    """Register the network routes on a composed ACL application."""
    app.state.network_history = load_network_history(engine)
    app.include_router(router, prefix="/api/v1")


async def _record(request):
    if (request.headers.get("content-type", "").split(";")[0].strip() != "application/json"
            or request.headers.get("content-encoding", "identity") != "identity"):
        raise HTTPException(415, "Expected uncompressed JSON")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 256 * 1024:
            raise HTTPException(413, "Network record too large")
        body.extend(chunk)
    try:
        payload = json.loads(body.decode("utf8"), object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)
        if isinstance(payload, dict) and set(payload) == {"record"} and isinstance(payload["record"], dict):
            return payload["record"]
    except (ValueError, RecursionError):
        raise HTTPException(422, "Invalid network JSON") from None
    raise HTTPException(422, "Expected one signed network record")


def _source(principal, request):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}", principal):
        raise HTTPException(404, "Unknown network")
    return request.app.state.network_history


async def _response(call, *args):
    try:
        body = await asyncio.to_thread(call, *args)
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
    return JSONResponse(body, headers={"Cache-Control": "no-store"})


@router.get("/{principal:path}/founder")
async def founder(principal: str, request: Request):
    return await _response(_source(principal, request).founder, principal)


@router.get("/{principal:path}/recovery")
async def recovery(principal: str, request: Request):
    return await _response(_source(principal, request).current, principal)


@router.put("/{principal:path}/genesis")
async def genesis(principal: str, request: Request):
    source = _source(principal, request)
    return await _response(source.enroll, principal, await _record(request))


@router.post("/{principal:path}/records")
async def admit(principal: str, request: Request):
    source = _source(principal, request)
    check = partial(authorize_cancel, os.environ.get("ACL_MEMBERSHIP_USER_ORIGIN", ""), request.headers.get("authorization"))
    return await _response(source.append, principal, await _record(request), check)
