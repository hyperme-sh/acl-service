"""Verify the Infra browser-owner's short-lived ACL operation proof."""
import base64
import hashlib
import hmac
import json
import re
import time
from urllib.parse import urlsplit

from controlplane_identity.nightly import admitted_run, current_binding
from acl_service.domain.history_store import HistoryConflict

PROOF = re.compile(r"([A-Za-z0-9_-]{1,4096})\.([a-f0-9]{64})")
HEXDIGEST = re.compile(r"[a-f0-9]{64}")
RUN = re.compile(r"[0-9]{1,20}-[0-9]{1,20}-s3rch-device-transfer")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SITE = "https://test.s3r.ch"
FIELDS = set("audience context expiresAt generation issuedAt method purpose request run target tenant version".split())
DEVICE = "/api/v1/acl/sociacl/device-transfer/"
CONTACT = "/api/v1/acl/sociacl/contacts/"
STATEMENT = r"/api/v1/acl/sociacl/statements/[A-Za-z0-9_-]{1,128}/test-signup(-actor)?"
SITE_DEVICE = "/api/identity/device/"


def allowed_route(path, method, site_path):
    if method != "POST":
        return False
    if path == DEVICE + "wallet-state":
        return site_path == SITE_DEVICE + "wallet-state"
    if path == DEVICE + "wallet-current":
        return site_path in (SITE_DEVICE + "wallet-current", SITE_DEVICE + "wallet-peer")
    if path in {CONTACT + action for action in ("config", "read", "write")}:
        return site_path == "/api" + path.removeprefix("/api/v1/acl/sociacl")
    statement = re.fullmatch(STATEMENT, path)
    if not statement:
        return False
    if statement[1] is None:
        return site_path == "/api/identity/sea-signup"
    return site_path in {
        "/api/identity/session", "/api/identity/sea/session", "/api/identity/sea/challenge",
        "/api/identity/sea/exchange", "/api/contacts/config", "/api/contacts/read", "/api/contacts/write",
    }


def verified_wallet_binding(token, key, deployed_scope, path, method, now):
    match = PROOF.fullmatch(token)
    if not match:
        raise ValueError("Journal proof refused")
    encoded, supplied = match.groups()
    signed = hmac.new(bytes.fromhex(key), b"wallet-device-run-v1." + encoded.encode(), hashlib.sha256)
    if not hmac.compare_digest(signed.hexdigest(), supplied):
        raise ValueError("Journal proof refused")
    raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    value = json.loads(raw)
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    if (canonical != raw or type(value) is not dict or set(value) != FIELDS
            or type(value["version"]) is not int or value["version"] != 1
            or value["purpose"] != "wallet-device-run" or value["audience"] != "acl"
            or value["tenant"] != deployed_scope["tenant"] or deployed_scope["suite"] != "s3rch-device-transfer"
            or not RUN.fullmatch(value["run"]) or not HEXDIGEST.fullmatch(value["generation"])
            or not all(UUID.fullmatch(value[field]) for field in ("request", "context", "tenant"))
            or type(value["issuedAt"]) is not int or type(value["expiresAt"]) is not int
            or value["expiresAt"] - value["issuedAt"] != 15 or not value["issuedAt"] <= now < value["expiresAt"]):
        raise ValueError("Journal proof refused")
    target = urlsplit(value["target"])
    if target.scheme + "://" + target.netloc != SITE or target.fragment:
        raise ValueError("Journal proof refused")
    if (value["method"] not in ("GET", "POST") or
            (not path.endswith("/test-signup-actor") and value["method"] != "POST") or
            not allowed_route(path, method, target.path)):
        raise ValueError("Journal proof refused")
    return {
        "version": 1, "run": value["run"], "generation": value["generation"],
        "operation": value["request"], "scope": deployed_scope, "wallet_journal": True,
        "wallet_expires_at": value["expiresAt"],
    }


def require_wallet_journal_active():
    binding = current_binding()
    if binding is not None and binding.get("wallet_journal") is True:
        if time.time() >= binding["wallet_expires_at"]:
            raise HistoryConflict("wallet journal proof expired")


class WalletJournalMiddleware:
    def __init__(self, app, *, key, scope):
        self.app, self.key, self.scope = app, key, scope

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        proofs = [value for name, value in scope.get("headers", ()) if name == b"x-infra-wallet-run"]
        if not proofs:
            await self.app(scope, receive, send)
            return
        try:
            if len(proofs) != 1 or self.scope is None:
                raise ValueError("Journal proof refused")
            binding = verified_wallet_binding(proofs[0].decode("ascii"), self.key, self.scope,
                                              scope["path"], scope["method"], int(time.time()))
        except (TypeError, ValueError, KeyError, UnicodeError):
            await send({"type": "http.response.start", "status": 403,
                        "headers": [(b"cache-control", b"private, no-store")]})
            await send({"type": "http.response.body", "body": b""})
            return
        with admitted_run(binding):
            await self.app(scope, receive, send)
