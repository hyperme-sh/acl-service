"""Authenticated transport for explicitly provisioned signed graph sources."""
import asyncio
import json
import re
import threading
from dataclasses import dataclass, replace
from typing import Awaitable, Callable, Protocol
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from auth_service.schemas import AuthMeResponse
from controlplane_identity.nightly import current_binding
from acl_service.deps import get_current_user, require_matched_tenant
from acl_service.wallet_journal import require_wallet_journal_active
from acl_service.domain.history_store import AdmissionRejected, HistoryConflict
from acl_service.domain.keyring_store import StoreRejected
from acl_service.infrastructure.forum_commit import PlanePublicationUnavailable, parse_publication
from acl_service.infrastructure.forum_owner_chain_floor import (
    OwnerChainFloor, PostgresForumOwnerChainFloors, valid_floor_principal,
)
from acl_service.interfaces.api.signed_store_routes import _unique_fields, _invalid_constant

router = APIRouter(prefix="/acl/sociacl/statements", tags=["SociACL"])

class Source(Protocol):
    tenant: str
    production_ready: bool
    def read(self, scope, at, cancel, *, owner_chain=False):
        """Read the current protected statement snapshot and its append fence."""

    def append(self, scope, at, fence, rows, cancel): ...
    def resolve_owner_chain(self, scope, at, key, floors, cancel):
        """Resolve the signing key and advance its owner-chain floor."""

    def enroll_test_signup(self, scope, body, witness, cancel, *, run_owner=None, run_expires=None) -> bool:
        """Enroll a wallet-backed actor in the selected TEST scope."""

    def test_signup_actor(self, scope, principal, run_owner, cancel) -> bool:
        """Check the principal against the current TEST run authority."""

    def retire_squad_fixture(self, scope, body, cancel):
        """Retire the disposable fixture and retain its outstanding cleanup targets."""

    def control_squad_fixture(self, scope, body, cancel):
        """Reserve a fixture or return the fixture that still requires cleanup."""

    def authorize_publication(self, scope, publication, cancel):
        """Check a signed publication against the protected delegation journal."""

@dataclass(frozen=True)
class StatementBinding:
    scope: str
    source: Source
    forum_publication: Callable[[dict], Awaitable[None]] | None = None
    owner_chain_floors: PostgresForumOwnerChainFloors | None = None
    delegation_source: Source | None = None
    test_signup: Callable[[dict, str, str, int], str] | None = None
    owner_chain_snapshot: bool = False
    owner_chain_resolve: bool = False

NATIVE_VAULT_SCOPE = "s3rch-native-vault"
NATIVE_VAULT_READ = "acl:vault:statements:read"

@router.post("/{scope}/{operation}")
async def statement_operation(scope: str, operation: str, request: Request,
    tenant: UUID = Depends(require_matched_tenant), user: AuthMeResponse = Depends(get_current_user)):
    return await graph_operation(scope, operation, request, tenant, user,
                                 namespace="statement", permission_prefix="acl:statements:")


def _floor_request(body, *, advance, batch):
    if batch:
        key = "changes" if advance else "principals"
        if not isinstance(body, dict) or set(body) != {key}:
            raise ValueError()
        items = body[key]
        if not isinstance(items, list) or not 1 <= len(items) <= 128:
            raise ValueError()
    else:
        items = [body]
    payload, principals = [], set()
    for item in items:
        if advance or not batch:
            keys = {"principal", "expectedPrev", "next"} if advance else {"principal"}
            if not isinstance(item, dict) or set(item) != keys:
                raise ValueError()
            principal = item["principal"]
        else:
            principal = item
        if not valid_floor_principal(principal) or principal in principals:
            raise ValueError()
        principals.add(principal)
        if advance:
            previous = None if item["expectedPrev"] is None else OwnerChainFloor.parse(item["expectedPrev"])
            next_floor = None if batch and item["next"] is None else OwnerChainFloor.parse(item["next"])
            payload.append((principal, previous, next_floor))
        else:
            payload.append(principal)
    return payload


async def graph_operation(scope, operation, request, tenant, user, *, namespace, permission_prefix):
    browser = getattr(request.state, "browser", None)
    owner_change = browser is not None and namespace == "statement" and operation in ("create", "rotate")
    squad_create = owner_change and operation == "create" and scope.startswith("squad_")
    squad_append = (browser is not None and namespace == "delegation"
                    and operation == "append" and scope.startswith("squad_"))
    if browser is not None:
        from acl_service.infrastructure import browser_graph
        if browser.tenant != tenant or browser.subject != user.sub or (not owner_change and operation not in ("snapshot", "append")):
            raise HTTPException(403, "Statement source refused")
        binding = await asyncio.to_thread(browser_graph.binding, browser, scope)
        if namespace == "delegation":
            if binding.delegation_source is None:
                raise HTTPException(403, "Delegation source refused")
            binding = replace(binding, source=binding.delegation_source, owner_chain_snapshot=False)
    else:
        bindings = getattr(request.app.state, namespace + "_bindings")
        if bindings is None: raise HTTPException(503, "Statement source unavailable")
        binding = bindings.get((tenant, user.sub, scope))
    if binding is None or binding.scope != scope or binding.source.tenant != str(tenant):
        raise HTTPException(403, "No statement source binding")
    if not binding.source.production_ready: raise HTTPException(503, "Statement source unavailable")
    publication = namespace == "statement" and operation == "forum-publication"
    if publication and (binding.forum_publication is None or binding.delegation_source is None):
        raise HTTPException(503, "Forum publication authority unavailable")
    floor_read = namespace == "statement" and operation in ("owner-chain-floor-read", "owner-chain-floors-read")
    floor_advance = namespace == "statement" and operation in ("owner-chain-floor-advance", "owner-chain-floors-advance")
    floor_batch = (floor_read or floor_advance) and operation.startswith("owner-chain-floors-")
    floor_operation = floor_read or floor_advance
    owner_resolution = namespace == "statement" and operation == "owner-chain-resolve"
    test_signup = namespace == "statement" and operation == "test-signup"
    signup_actor = namespace == "statement" and operation == "test-signup-actor"
    run_owner = run_expires = None
    if test_signup or signup_actor:
        admitted = current_binding()
        if admitted is not None:
            if admitted["scope"]["suite"] != "s3rch-device-transfer" or admitted["scope"]["tenant"] != str(tenant):
                raise HTTPException(403, "TEST device run required")
            run_owner = {key: admitted[key] for key in ("run", "generation")}
            run_expires = admitted.get("wallet_expires_at")
        if signup_actor and run_owner is None:
            raise HTTPException(403, "TEST device run required")
    test_squad = namespace == "statement" and operation == "test-squad-retirement"
    test_controller = namespace == "statement" and operation == "test-squad-controller"
    test_fixture = test_signup or signup_actor or test_squad or test_controller
    if operation not in ("snapshot", "append") and not (owner_change or publication or floor_operation or test_fixture or owner_resolution):
        raise HTTPException(404, "Unknown operation")
    permission = permission_prefix + ("read" if operation == "snapshot" or floor_read else "write")
    if test_fixture:
        if not binding.test_signup:
            raise HTTPException(403, "No TEST signup binding")
        permission = "acl:statements:test-signup"
    if owner_resolution:
        if not binding.owner_chain_resolve:
            raise HTTPException(403, "No owner-chain resolution binding")
        permission = "acl:statements:resolve-owner-chain"
    vault_reader = (namespace == "statement" and scope == NATIVE_VAULT_SCOPE
                    and operation == "snapshot" and NATIVE_VAULT_READ in user.scopes)
    if permission not in user.scopes and not vault_reader:
        raise HTTPException(403, "Statement scope required")
    if (floor_operation or owner_resolution) and binding.owner_chain_floors is None:
        raise HTTPException(503, "Owner-chain floor unavailable")
    if not request.app.state.rate_limiter.allow(tenant, user.sub): raise HTTPException(429, "Rate limit exceeded")
    slots = getattr(request.app.state, namespace + "_slots")
    if slots.locked(): raise HTTPException(429, "Statement source busy")
    await slots.acquire()
    stopped = threading.Event()
    work = None
    def guard():
        if stopped.is_set(): raise HistoryConflict("request expired")
        require_wallet_journal_active()
    try:
        deadline = 3 if squad_create or squad_append else 1.5
        async with asyncio.timeout(6 if publication else deadline):
            if request.headers.get("content-type", "").split(";")[0] != "application/json" or request.headers.get("content-encoding", "identity") != "identity":
                raise HTTPException(415, "Expected uncompressed JSON")
            data = bytearray()
            if floor_operation:
                limit = 192 * 1024 if floor_batch else 2048
            elif test_fixture:
                limit = 4096
            elif publication or owner_resolution:
                limit = 2048
            else:
                limit = 70000
            async for chunk in request.stream():
                if len(data) + len(chunk) > limit: raise HTTPException(413, "Request too large")
                data.extend(chunk)
            try:
                body = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)
                if floor_operation:
                    payload = _floor_request(body, advance=floor_advance, batch=floor_batch)
                elif owner_resolution:
                    if (type(body) is not dict or set(body) != {"evaluatedAt", "key"}
                            or type(body["evaluatedAt"]) is not int or not 0 <= body["evaluatedAt"] <= 2**53 - 1
                            or type(body["key"]) is not str or
                            re.fullmatch(r"[A-Za-z0-9_-]{64}\.[A-Za-z0-9_-]{64}", body["key"]) is None):
                        raise ValueError()
                elif publication:
                    body = parse_publication(body)
                elif signup_actor:
                    if type(body) is not dict or set(body) != {"principal"} or type(body["principal"]) is not str or len(body["principal"]) != 129:
                        raise ValueError()
                elif not test_fixture:
                    keys = {"evaluatedAt"} if operation == "snapshot" else {"evaluatedAt", "fence", "rows"}
                    if operation == "create":
                        keys = {"evaluatedAt", "forum", "rows"}
                    if not isinstance(body, dict) or set(body) != keys or type(body["evaluatedAt"]) is not int:
                        raise ValueError()
                    json.dumps(body, allow_nan=False)
            except (ValueError, RecursionError) as exc: raise HTTPException(400, "Invalid request") from exc
            if test_signup:
                options = {} if run_owner is None else {"run_owner": run_owner}
                if run_expires is not None:
                    options["run_expires"] = run_expires
                work = asyncio.create_task(asyncio.to_thread(binding.source.enroll_test_signup, scope, body, binding.test_signup, guard, **options))
                result = {"created": await asyncio.shield(work)}
            elif signup_actor:
                work = asyncio.create_task(asyncio.to_thread(binding.source.test_signup_actor, scope, body["principal"], run_owner, guard))
                result = {"admitted": await asyncio.shield(work)}
            elif test_squad:
                work = asyncio.create_task(asyncio.to_thread(binding.source.retire_squad_fixture, scope, body, guard))
                result = await asyncio.shield(work)
            elif test_controller:
                work = asyncio.create_task(asyncio.to_thread(binding.source.control_squad_fixture, scope, body, guard))
                result = await asyncio.shield(work)
            elif floor_read:
                work = asyncio.create_task(asyncio.to_thread(binding.owner_chain_floors.read, scope, payload, guard))
                floors = [floor.to_json() if floor is not None else None for floor in await asyncio.shield(work)]
                result = {"initialized": True, **({"floors": floors} if floor_batch else {"floor": floors[0]})}
            elif floor_advance:
                work = asyncio.create_task(asyncio.to_thread(binding.owner_chain_floors.advance, scope, payload, guard))
                await asyncio.shield(work)
                result = {"ok": True}
            elif owner_resolution:
                work = asyncio.create_task(asyncio.to_thread(
                    binding.source.resolve_owner_chain, scope, body["evaluatedAt"], body["key"],
                    binding.owner_chain_floors, guard))
                result = await asyncio.shield(work)
            elif owner_change:
                options = {"refresh": request.state.refresh_browser} if squad_create else {}
                work = asyncio.create_task(asyncio.to_thread(binding.source.owner_change, operation, body, guard, **options))
                result = {"ok": await asyncio.shield(work)}
            elif operation == "snapshot":
                options = {"owner_chain": True} if binding.owner_chain_snapshot else {}
                work = asyncio.create_task(asyncio.to_thread(
                    binding.source.read, scope, body["evaluatedAt"], guard, **options))
                result = await asyncio.shield(work)
            elif publication:
                authorize = binding.delegation_source.authorize_publication
                work = asyncio.create_task(asyncio.to_thread(authorize, scope, body, guard))
                await asyncio.shield(work)
                # Plane reads this journal. Release its source lock before the call.
                await binding.forum_publication(body)
                work = asyncio.create_task(asyncio.to_thread(authorize, scope, body, guard))
                await asyncio.shield(work)
                result = {"version": 1, "digest": body["digest"]}
            else:
                options = {"refresh": request.state.refresh_browser} if squad_append else {}
                work = asyncio.create_task(asyncio.to_thread(
                    binding.source.append, scope, body["evaluatedAt"], body["fence"], body["rows"], guard, **options))
                result = {"ok": await asyncio.shield(work)}
            return JSONResponse(result, headers={"Cache-Control": "private, no-store"})
    except HistoryConflict as exc: raise HTTPException(409, "Statement source changed") from exc
    except AdmissionRejected as exc: raise HTTPException(403, "Statement source rejected") from exc
    except PlanePublicationUnavailable as exc: raise HTTPException(503, "Plane publication unavailable") from exc
    except StoreRejected as exc:
        if publication:
            raise HTTPException(503, "Forum publication authority unavailable") from exc
        if test_fixture:
            raise HTTPException(503, "TEST signup source unavailable") from exc
        if not (floor_operation or owner_resolution):
            raise
        raise HTTPException(503, "Owner-chain floor unavailable") from exc
    except RuntimeError as exc: raise HTTPException(503, "Statement source unavailable") from exc
    except TimeoutError as exc: raise HTTPException(503, "Statement source timed out") from exc
    finally:
        stopped.set()
        if work is not None and not work.done():
            # Timeout cannot release a backend slot while its thread still runs.
            def finished(task):
                if not task.cancelled(): task.exception()
                slots.release()
            work.add_done_callback(finished)
        else: slots.release()
