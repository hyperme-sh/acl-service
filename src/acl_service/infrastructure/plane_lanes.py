"""Opaque ciphertext transport through Plane. No caller identity crosses this boundary."""
import base64
import hashlib
import json
import os
import re

import httpx


class LaneCapacity(Exception):
    pass


class LaneUnavailable(Exception):
    pass


def validate_lane(lane):
    if not isinstance(lane, str) or not re.fullmatch("[0-9a-f]{64}", lane):
        raise ValueError("Invalid lane")


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise LaneUnavailable()
    return obj


class PlaneLanes:
    def __init__(self, channel, minimum, maximum):
        self.channel = channel
        self.minimum = minimum
        self.maximum = maximum

    def _post(self, operation, lane, **fields):
        validate_lane(lane)
        target = dict(channel=self.channel, lane_id=lane)
        token = os.getenv("PLANE_ACL_LANES_TOKEN", "").strip()
        try:
            origin = httpx.URL(os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL") or "")
            if (not token or origin.scheme != "https" or not origin.host or origin.path != "/"
                    or origin.userinfo or origin.query or origin.fragment):
                raise LaneUnavailable()
            url = origin.join("/api/v1/hypermesh/internal/acl/lanes/" + operation)
            headers = {"Authorization": "Bearer " + token, "Accept-Encoding": "identity"}
            with httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client:
                with client.stream("POST", url, json={**target, **fields}, headers=headers) as response:
                    if operation == "append" and response.status_code == 429:
                        raise LaneCapacity()
                    if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                        raise LaneUnavailable()
                    raw = bytearray()
                    for chunk in response.iter_bytes():
                        if len(raw) + len(chunk) > 2 * 1024 * 1024:
                            raise LaneUnavailable()
                        raw.extend(chunk)
            result = json.loads(raw, object_pairs_hook=unique)
            if not isinstance(result, dict) or any(result.get(k) != v for k, v in target.items()):
                raise LaneUnavailable()
            return result
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, RecursionError):
            raise LaneUnavailable() from None

    def append(self, lane, ciphertext):
        if not isinstance(ciphertext, bytes) or not self.minimum <= len(ciphertext) <= self.maximum:
            raise ValueError("Invalid ciphertext")
        digest = hashlib.sha256(ciphertext).hexdigest()
        result = self._post("append", lane, ciphertext=base64.b64encode(ciphertext).decode("ascii"))
        if result.get("id") != digest:
            raise LaneUnavailable()
        return digest

    def read(self, lane):
        rows = self._post("read", lane).get("messages")
        if not isinstance(rows, list) or len(rows) > 128:
            raise LaneUnavailable()
        messages = {}
        total = 0
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("ciphertext"), str):
                raise LaneUnavailable()
            try:
                data = base64.b64decode(row["ciphertext"], validate=True)
            except ValueError:
                raise LaneUnavailable() from None
            total += len(data)
            digest = hashlib.sha256(data).hexdigest()
            if (not self.minimum <= len(data) <= self.maximum or total > 1024 * 1024
                    or digest != row.get("id") or digest in messages
                    or base64.b64encode(data).decode("ascii") != row["ciphertext"]):
                raise LaneUnavailable()
            messages[digest] = data
        return [{"id": digest, "ciphertext": data} for digest, data in messages.items()]
