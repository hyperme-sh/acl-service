"""Parse tenant context. Route dependencies match it to authenticated claims."""
import uuid

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from acl_service.infrastructure.witness_policy_publication import PUBLIC_POLICY_PATH
from acl_service.infrastructure.contact_lane_store import is_contact_lane_path
from acl_service.interfaces.api.network_history_routes import is_network_history_path


class TenantHeaderMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path, method = request.url.path, request.method
        if ((method == "GET" and path == PUBLIC_POLICY_PATH)
                or is_contact_lane_path(path, method)
                or is_network_history_path(path, method)
                or (method == "POST" and path == "/internal/events")):
            return await call_next(request)

        values = request.headers.getlist("X-Tenant-ID")
        try:
            if len(values) > 1:
                raise ValueError
            request.state.tenant_id = uuid.UUID(values[0]) if values else None
        except ValueError:
            return JSONResponse(status_code=400, content={"error": "Invalid X-Tenant-ID"})
        return await call_next(request)
