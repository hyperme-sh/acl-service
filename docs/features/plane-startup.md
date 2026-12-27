# ACL staged Plane startup

Set `PLANE_STARTUP_MODE=staged` only for the TEST migration. The image
starts without a database or background consumers. `GET /api/v1/health/`
reports process liveness with `ready: false`. Version reporting remains
available. Except for the explicitly enabled [isolated TEST owner](staged-startup.md),
readiness and authorization, policy and membership operations return
HTTP 503 with no-store until their Plane contracts are available.
No permission, identity or verification result is inferred from a failed call.
Keep the setting absent on existing deployments.

The full runtime also runs without a request-wide async pool. It still
requires the synchronous database engine for the remaining legacy stores.
Header parsing supplies request context only. Authorization checks remain
with the authenticated route dependencies and stores.

Track the [Plane migration](https://github.com/hyperme-sh/plane/issues/28).
