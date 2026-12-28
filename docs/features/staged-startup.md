# Staged ACL for the TEST startup owner

[Startup consumers](https://github.com/hyperme-sh/docs/blob/main/architecture/startup-consumers.md)

With PLANE_STARTUP_MODE=staged and STARTUP_IDENTITY_ENABLED=1, the ACL
process reads the private v2 mapping from STARTUP_IDENTITY_CONFIG_FILE.
The tenant and synthetic broker subject must be the fixed TEST owner.
Default staged health remains unready for the full ACL surface.

POST /api/v1/internal/startup/reconcile requires ACL_STARTUP_TOKEN and
the mapping_sha256 command. Auth confirms the exact person and organization
bindings through STARTUP_AUTH_URL on the private TEST status listener with
AUTH_STARTUP_READ_TOKEN. A replay rechecks that binding.

POST /api/v1/acl/enforce verifies the caller with AUTH_SERVICE_URL at the
Compose Auth origin. The subject, verified tenant and X-Tenant-ID must
match the owner. Only exact RBAC pairs for enabled platform administration,
declared organization roles and marketplace listing creation can be allowed.
Keycloak administration, purchases, wildcard grants and foreign organizations
are excluded. No request can choose a peer URL or supply policy rows.

ACL uses [Plane startup operations](https://github.com/hyperme-sh/plane/blob/main/docs/features/startup-owners.md)
at HYPERMESH_PLANE_URL or PLANE_SERVICE_URL on the Compose network.
PLANE_ACL_STARTUP_TOKEN must differ from both startup credentials.
Reconciliation writes the creation grant and returns the person ID, mapping
fingerprint, status and grant count. Each decision rechecks the current binding
and Plane grant. Missing, conflicting or unavailable state cannot authorize a
request. The service never opens a database session in staged mode.

Staged reconciliation reports HTTP 503 when Auth or Plane is unavailable.
A mapping conflict still returns 409. If the Auth status read fails, ACL
stops before requesting a listing grant. ACL does not retry writes.
