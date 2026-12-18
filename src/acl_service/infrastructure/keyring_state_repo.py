"""Send verified keyring operations to Plane once. Never retry a signed write."""
import json
import os
import re

import httpx

from acl_service.domain.keyring_store import MAX_GENERATION, KeyringState, StoreRejected


def _number(value):
    if type(value) is not int or not 0 <= value <= MAX_GENERATION:
        raise StoreRejected()
    return value


def _ciphertext(value):
    if not isinstance(value, str) or len(value) > 16777216 or len(value) % 2 or not re.fullmatch('[0-9a-f]*', value):
        raise StoreRejected()
    return bytes.fromhex(value)


def _request(operation, principal, **values):
    origin = os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL") or ""
    token = os.getenv("PLANE_ACL_KEYRING_TOKEN", "").strip()
    try:
        url = httpx.URL(origin.strip())
        if (not token or not url.host or url.scheme != "https" or url.userinfo or url.query
                or url.fragment or url.path != "/" or not isinstance(principal, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{64}[.][A-Za-z0-9_-]{64}", principal)):
            raise StoreRejected()
        target = url.join("/api/v1/hypermesh/internal/acl/keyring/" + operation)
        headers = {"Authorization": "Bearer " + token, "Accept-Encoding": "identity"}
        with httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client:
            with client.stream("POST", target, headers=headers, json={"principal": principal, **values}) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise StoreRejected()
                data = bytearray()
                for chunk in response.iter_bytes(chunk_size=65536):
                    if len(data) + len(chunk) > 33554432 + 2048:
                        raise StoreRejected()
                    data.extend(chunk)
        row = json.loads(data)
        if not isinstance(row, dict) or set(row) != {"principal", "state"} or row["principal"] != principal:
            raise StoreRejected()
        state = row["state"]
        if state is None and operation == "read":
            return None
        if not isinstance(state, dict) or set(state) != {
            "head_floor", "recovery_generation", "wrap_generation", "recovery", "wraps"
        }:
            raise StoreRejected()
        result = KeyringState(_number(state["head_floor"]), _number(state["recovery_generation"]),
                              _number(state["wrap_generation"]), _ciphertext(state["recovery"]),
                              _ciphertext(state["wraps"]))
        if operation != "read" and result.head_floor != values["head"]:
            raise StoreRejected()
        return result
    except (ValueError, TypeError, httpx.HTTPError, httpx.InvalidURL):
        raise StoreRejected() from None


class PlaneKeyringStore:
    def read_state(self, principal):
        return _request("read", principal)

    def observe_verified_head(self, principal, head):
        return _request("observe", principal, head=_number(head))

    def compare_and_swap_verified(self, principal, *, head, kind, expected_generation, payload):
        if kind not in ("recovery", "wraps") or not isinstance(payload, bytes) or len(payload) > 8388608:
            raise StoreRejected()
        state = _request("change", principal, head=_number(head), kind=kind,
                         expected_generation=_number(expected_generation), ciphertext=payload.hex())
        generation = state.recovery_generation if kind == "recovery" else state.wrap_generation
        if generation != expected_generation + 1 or getattr(state, kind) != payload:
            raise StoreRejected()
        return state
