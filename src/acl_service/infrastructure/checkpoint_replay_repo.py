"""Plane commits a challenge exactly once before ACL signs."""
import os
import json
import re
import time

import httpx

from acl_service.infrastructure.witness_signer import WitnessRejected


class PlaneCheckpointReplayStore:
    def consume(self, request_hash: str, consumed_at: int, *, timeout_ms: int) -> None:
        if (type(timeout_ms) is not int or not 1 <= timeout_ms <= 5000
                or type(consumed_at) is not int or not 0 <= consumed_at <= 9007199254740991
                or not isinstance(request_hash, str) or not re.fullmatch("[0-9a-f]{64}", request_hash)):
            raise WitnessRejected()
        origin = os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL") or ""
        token = os.getenv("PLANE_ACL_CHECKPOINT_TOKEN", "").strip()
        deadline = time.monotonic() + timeout_ms / 1000
        try:
            url = httpx.URL(origin.strip())
            if (not token or url.scheme != "https" or not url.host or url.userinfo
                    or url.query or url.fragment or url.path != "/"):
                raise WitnessRejected()
            with httpx.Client(timeout=timeout_ms / 1000, trust_env=False, follow_redirects=False) as client:
                with client.stream(
                    "POST", url.join("/api/v1/hypermesh/internal/acl/checkpoints/consume"),
                    headers={"Authorization": "Bearer " + token, "Accept-Encoding": "identity"},
                    json={"request_hash": request_hash, "consumed_at": consumed_at, "timeout_ms": timeout_ms},
                ) as response:
                    if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                        raise WitnessRejected()
                    data = bytearray()
                    for chunk in response.iter_bytes():
                        if time.monotonic() >= deadline or len(data) + len(chunk) > 512:
                            raise WitnessRejected()
                        data.extend(chunk)
                    reply = json.loads(data)
            if (time.monotonic() >= deadline or not isinstance(reply, dict)
                    or reply.get("consumed") is not True or reply.get("request_hash") != request_hash):
                raise WitnessRejected()
        except (ValueError, httpx.InvalidURL, httpx.HTTPError):
            raise WitnessRejected() from None
