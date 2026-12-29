"""Only the fixed synthetic TEST owner may use staged ACL decisions."""
import hmac
import os
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
import httpx

from acl_service._startup_contract import fingerprint, load
from acl_service.domain.dtos import EnforceRequest, EnforceResponse
from acl_service.startup_identity import desired
from acl_service.startup_routes import Command

router = APIRouter()
TENANT = "5554b4d4-13c6-56d8-82b5-8502cb6fa20f"
PERSON = "994162c8-c946-59c5-8850-004b0dbe6e18"
STATUS_ORIGIN = "https://api.test.hyperme.sh:8448"
AUTH_ORIGIN = "http://auth:8000"
LISTING_CREATE = ("/marketplace/listings", "create")


def mapping():
    if os.getenv("STARTUP_IDENTITY_ENABLED") != "1":
        raise ValueError
    credentials = {os.environ[name] for name in (
        "AUTH_STARTUP_READ_TOKEN", "PLANE_ACL_STARTUP_TOKEN", "ACL_STARTUP_TOKEN"
    )}
    if len(credentials) != 3 or any(not v or v != v.strip() for v in credentials):
        raise ValueError
    config = load(Path(os.environ["STARTUP_IDENTITY_CONFIG_FILE"]))
    binding = config["binding"]
    if (binding["version"] != 2 or config["owner"]["tenant_id"] != TENANT
            or binding["oidc"]["broker_subject"] != PERSON):
        raise ValueError
    return config


def bearer(request):
    values = request.headers.getlist("authorization")
    if len(values) != 1 or not values[0].startswith("Bearer ") or not values[0][7:].strip():
        raise HTTPException(401, "One bearer credential required")
    return values[0]


async def peer(client, method, url, authorization, *, tenant=False, **kwargs):
    headers = {"Authorization": authorization}
    if tenant:
        headers["X-Tenant-ID"] = TENANT
    response = await client.request(method, url, headers=headers, **kwargs)
    if response.is_server_error:
        raise HTTPException(503, "Startup policy upstream unavailable")
    if response.status_code != 200:
        raise ValueError
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError
    return data


async def authenticate(client, request, body):
    if (request.headers.getlist("x-tenant-id") != [TENANT]
            or body.sub != "user:" + PERSON):
        raise HTTPException(403, "Startup subject or tenant mismatch")
    if os.getenv("AUTH_SERVICE_URL") != AUTH_ORIGIN:
        raise ValueError
    token = bearer(request)
    try:
        identity = await peer(client, "GET", AUTH_ORIGIN + "/auth/me", token, tenant=True)
    except ValueError:
        raise HTTPException(403, "Bound startup session required") from None
    if identity.get("tenant_id") != TENANT or identity.get("sub") != PERSON:
        raise HTTPException(403, "Bound startup session required")


async def permissions(client, config, stamp):
    if os.getenv("STARTUP_AUTH_URL") != STATUS_ORIGIN:
        raise ValueError
    person = await peer(client, "POST", STATUS_ORIGIN + "/auth/startup/status",
                        "Bearer " + os.environ["AUTH_STARTUP_READ_TOKEN"],
                        json={"mapping_sha256": stamp})
    _, grants = desired(config, person)
    return {(rule[1], rule[2]) for kind, rule in grants if kind == "p"}


async def listing_grant(client, stamp, *, reconcile):
    origin = os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL")
    if origin != "http://plane:8000":
        raise ValueError
    url = f"{origin}/api/v1/hypermesh/internal/acl/{TENANT}/startup-listing/{PERSON}"
    command = {"mapping_sha256": stamp}
    data = await peer(client, "PUT" if reconcile else "GET", url,
                      "Bearer " + os.environ["PLANE_ACL_STARTUP_TOKEN"], tenant=True,
                      **({"json": command} if reconcile else {"params": command}))
    if (data.get("tenant_id") != TENANT or data.get("person_id") != PERSON
            or data.get("mapping_sha256") != stamp or type(data.get("allow")) is not bool):
        raise ValueError
    return data["allow"]


@router.post("/internal/startup/reconcile")
async def reconcile(command: Command, request: Request):
    expected = os.getenv("ACL_STARTUP_TOKEN")
    if not expected or not hmac.compare_digest(bearer(request).encode(), ("Bearer " + expected).encode()):
        raise HTTPException(401, "Scoped startup credential required")
    try:
        config = mapping()
        stamp = fingerprint(config)
        if stamp != command.mapping_sha256:
            raise ValueError
        async with httpx.AsyncClient(timeout=10, trust_env=False, follow_redirects=False) as client:
            grants = await permissions(client, config, stamp)
            if not await listing_grant(client, stamp, reconcile=True):
                raise ValueError
        return {"status": "reconciled", "mapping_sha256": stamp,
                "person_id": PERSON, "grant_count": len(grants) + 1}
    except httpx.TransportError:
        raise HTTPException(503, "Startup policy upstream unavailable") from None
    except (ValueError, KeyError, OSError, TypeError, AttributeError, httpx.HTTPError):
        raise HTTPException(409, "Startup mapping unavailable or conflicting") from None


@router.post("/acl/enforce")
async def enforce(body: EnforceRequest, request: Request) -> EnforceResponse:
    try:
        async with httpx.AsyncClient(timeout=10, trust_env=False, follow_redirects=False) as client:
            await authenticate(client, request, body)
            if body.model != "rbac" or body.extra is not None:
                return EnforceResponse(allow=False)
            config = mapping()
            stamp = fingerprint(config)
            grants = await permissions(client, config, stamp)
            if not await listing_grant(client, stamp, reconcile=False):
                return EnforceResponse(allow=False)
            return EnforceResponse(allow=(body.obj, body.act) in grants | {LISTING_CREATE})
    except (ValueError, KeyError, OSError, TypeError, AttributeError, httpx.HTTPError):
        raise HTTPException(503, "Startup policy unavailable") from None
