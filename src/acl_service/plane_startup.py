"""Opt-in ACL runtime during the Plane migration."""
import asyncio
import os
import re
from contextlib import asynccontextmanager
from types import MappingProxyType
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse


TEST_TENANT = "afee9b29-1706-5590-bbbf-e58df8945ac0"
TEST_ISSUER = "https://auth.test.hyperme.sh/realms/controlplane"
ISSUER_SUBJECT = "test-s3rch-keycloak"


def squad_routes(app):
    from api.infrastructure.tenant_user_rate_limiter import TenantUserRateLimiter
    from auth_service.deps import get_access_token_claims
    from controlplane_api.config import settings
    from acl_service.infrastructure.credential_bindings import load_credential_bindings
    from acl_service.interfaces.api.agent_authority_routes import squad_router
    from acl_service.interfaces.api.delegation_routes import router as delegations
    from acl_service.interfaces.api.credential_routes import issuer_router
    from acl_service.interfaces.api.statement_routes import router as statements
    from acl_service.middleware import TenantHeaderMiddleware
    from acl_service.nightly import verified_claims

    if (settings.keycloak_issuer != TEST_ISSUER
            or os.getenv("S3RCH_ACL_ENROLLMENT_ISSUER") != TEST_ISSUER
            or os.getenv("S3RCH_SPANOPTICON_TENANT_ID") != TEST_TENANT
            or os.getenv("S3RCH_ACL_ISSUER_SUBJECT") != ISSUER_SUBJECT):
        raise ValueError("Invalid staged TEST issuer configuration")

    async def browser_squad(request: Request, scope: str, operation: str, claims=Depends(get_access_token_claims)):
        if (not getattr(request.state, "browser", None)
                or not re.fullmatch("squad_[0-9a-f]{64}_[0-9a-f]{32}", scope)
                or operation not in {"create", "rotate", "snapshot", "append"}):
            raise HTTPException(403, "Staged Squad operation refused")

    app.dependency_overrides[get_access_token_claims] = verified_claims
    app.add_middleware(TenantHeaderMiddleware)
    app.state.rate_limiter = TenantUserRateLimiter(per_minute=settings.acl_rate_limit_per_minute)
    app.state.browser_limiter = TenantUserRateLimiter(per_minute=settings.acl_rate_limit_per_minute)
    app.state.browser_slots = asyncio.Semaphore(2)
    app.state.credential_slots = asyncio.Semaphore(2)
    app.state.statement_slots = asyncio.Semaphore(2)
    app.state.delegation_slots = app.state.statement_slots
    app.state.agent_authority_slots = asyncio.Semaphore(2)
    app.include_router(squad_router, prefix="/api/v1")
    app.include_router(delegations, prefix="/api/v1", dependencies=[Depends(browser_squad)])
    app.include_router(issuer_router)
    app.include_router(statements, prefix="/api/v1", dependencies=[Depends(browser_squad)])

    bindings = load_credential_bindings(issuer_only=True) or {}
    if set(bindings) != {(UUID(TEST_TENANT), ISSUER_SUBJECT)}:
        for source in {id(b.source): b.source for b in bindings.values()}.values():
            source.store.close()
        raise ValueError("Expected a single staged TEST issuer binding")
    app.state.credential_bindings = MappingProxyType(bindings)


def create_app():
    if any(os.getenv(key) for key in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE")):
        raise ValueError("Staged Plane mode cannot use a database connection")
    @asynccontextmanager
    async def lifespan(app):
        try:
            yield
        finally:
            for binding in getattr(app.state, "credential_bindings", {}).values():
                binding.source.store.close()

    app = FastAPI(lifespan=lifespan, title="ACL", docs_url=None, redoc_url=None, openapi_url=None)

    from controlplane_api.version import router as version_router

    app.include_router(version_router)
    if os.getenv("STARTUP_IDENTITY_ENABLED") == "1":
        from acl_service.staged_policy import router as startup_policy
        app.include_router(startup_policy, prefix="/api/v1")
    if os.getenv("S3RCH_TEST_SQUAD_CREATION") == "true":
        squad_routes(app)

    @app.get("/api/v1/health/")
    def live():
        return {"status": "alive", "ready": False, "mode": "staged"}

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
    def unavailable():
        return JSONResponse(
            {"detail": "ACL Plane operations unavailable", "ready": False},
            status_code=503,
            headers={"Cache-Control": "no-store"},
        )

    return app
