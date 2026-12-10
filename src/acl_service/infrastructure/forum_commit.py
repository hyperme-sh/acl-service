"""Forward a contributor's signed artifact publication to a fixed Plane origin."""
import asyncio
import json
import re
from urllib.parse import urlsplit
from uuid import UUID

from acl_service.domain.history_store import AdmissionRejected, HistoryConflict

REQUEST_SECONDS = 3
_PUBLICATION_FIELDS = {
    "version", "bot_id", "forum_id", "task_id", "assignment_id", "session_id", "delivery_id",
    "delegation_id", "principal", "artifact_kind", "digest", "signature",
}
_UUID_FIELDS = ("bot_id", "task_id", "assignment_id", "session_id", "delivery_id")
_SIGNED_FIELDS = {
    "forum_id": r"[!-~]{1,256}",
    "delegation_id": r"[a-f0-9]{64}",
    "principal": r"[A-Za-z0-9_-]{64}\.[A-Za-z0-9_-]{64}",
    "digest": r"[a-f0-9]{64}",
    "signature": r"[A-Za-z0-9_-]{128}",
}


class PlanePublicationUnavailable(Exception):
    pass


def parse_publication(value):
    if (not isinstance(value, dict) or set(value) != _PUBLICATION_FIELDS
            or type(value["version"]) is not int or value["version"] != 1
            or value["artifact_kind"] not in ("brief", "workbook", "preview")):
        raise ValueError("Invalid artifact publication")
    for field in _UUID_FIELDS:
        raw = value[field]
        if not isinstance(raw, str) or len(raw) != 36:
            raise ValueError("Invalid publication UUID")
        parsed = UUID(raw)
        if not parsed.int or str(parsed) != raw:
            raise ValueError("Invalid publication UUID")
    for field, pattern in _SIGNED_FIELDS.items():
        if not isinstance(value[field], str) or not re.fullmatch(pattern, value[field]):
            raise ValueError("Invalid signed publication field")
    return dict(value)


def plane_publication_origin(value):
    if not isinstance(value, str) or not re.fullmatch(r"https://[a-z0-9.:-]{1,248}", value):
        raise ValueError("Invalid Plane publication origin")
    parsed = urlsplit(value)
    host, port = parsed.hostname, parsed.port
    authority = host if port is None else f"{host}:{port}"
    if not host or port in (0, 443) or value != "https://" + authority:
        raise ValueError("Invalid Plane publication origin")
    return value


def plane_forum_publication(origin, tenant, *, transport=None):
    import httpx

    origin = plane_publication_origin(origin)

    async def decide(publication):
        body = parse_publication(publication)
        bot = body.pop("bot_id")
        target = f"{origin}/api/v1/hypermesh/bots/{bot}/forum/publications"
        headers = {"X-Tenant-ID": str(tenant), "Accept-Encoding": "identity"}
        try:
            async with asyncio.timeout(REQUEST_SECONDS):
                async with httpx.AsyncClient(trust_env=False, follow_redirects=False,
                                             transport=transport, timeout=REQUEST_SECONDS) as client:
                    async with client.stream("POST", target, json=body, headers=headers) as response:
                        if response.status_code == 403:
                            raise AdmissionRejected("Plane refused artifact publication")
                        if response.status_code == 409:
                            raise HistoryConflict("Plane publication changed")
                        if response.status_code != 200:
                            raise PlanePublicationUnavailable()
                        data = bytearray()
                        async for chunk in response.aiter_bytes():
                            if len(data) + len(chunk) > 1024:
                                raise PlanePublicationUnavailable()
                            data.extend(chunk)
                        try:
                            decision = json.loads(data)
                        except (ValueError, RecursionError):
                            raise PlanePublicationUnavailable() from None
                        if (not isinstance(decision, dict) or type(decision.get("version")) is not int
                                or decision != {"version": 1, "digest": body["digest"]}):
                            raise PlanePublicationUnavailable()
        except (TimeoutError, httpx.HTTPError):
            raise PlanePublicationUnavailable() from None

    return decide
