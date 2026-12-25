"""Opt-in ACL runtime during the Plane migration."""
import os

from fastapi import FastAPI
from fastapi.responses import JSONResponse


def create_app():
    if any(os.getenv(key) for key in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE")):
        raise ValueError("Staged Plane mode cannot use a database connection")
    app = FastAPI(title="ACL", docs_url=None, redoc_url=None, openapi_url=None)

    from controlplane_api.version import router as version_router

    app.include_router(version_router)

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
