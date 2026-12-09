"""Read network admin authority from User for this request's signed subject."""
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

from acl_service.domain.network_history import NetworkHistoryUnavailable


def authorize_cancel(origin, bearer, principal, subject):
    if not bearer or not bearer.startswith("Bearer ") or not bearer[7:]:
        raise PermissionError("Authenticated network admin required")
    url = urlsplit(origin)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.password is not None or url.path not in ("", "/") or url.query or url.fragment):
        raise NetworkHistoryUnavailable("User authority unavailable")
    request_id = str(uuid4())
    body = dict(version=1, request_id=request_id, action="network.recovery.cancel",
                network=principal, cancel_subject=subject)
    try:
        with httpx.Client(follow_redirects=False, trust_env=False, timeout=3) as client:
            result = client.post(origin.rstrip("/") + "/api/v1/authority/check",
                                 headers={"Authorization": bearer}, json=body)
            if result.status_code in (401, 403):
                raise PermissionError("Current network admin required")
            result.raise_for_status()
            decision = result.json()
    except (ValueError, httpx.HTTPError):
        raise NetworkHistoryUnavailable("User authority unavailable") from None
    if (not isinstance(decision, dict) or decision.get("subject") != subject
            or any(decision.get(k) != v for k, v in body.items())
            or decision.get("allowed") is not True):
        raise PermissionError("Current network admin required")
