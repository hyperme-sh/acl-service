# Plane policy storage

For [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md),
the full ACL runtime can use [Plane policy storage](https://github.com/hyperme-sh/plane/pull/94)
and [user creation](https://github.com/hyperme-sh/plane/pull/84) together.
Keep the default backend until Plane has authoritative policy state and
the notification relay is ready. Stop legacy writers before switching.
Do not mix backends across replicas. No automatic fallback or copying occurs.

Set `ACL_POLICY_STORE=plane` only with a private HTTPS origin in
`HYPERMESH_PLANE_URL` or `PLANE_SERVICE_URL` and three distinct credentials
`PLANE_ACL_POLICY_READ_TOKEN`, `PLANE_ACL_POLICY_WRITE_TOKEN` and
`PLANE_ACL_USER_CREATED_TOKEN`. The full runtime refuses this mode with
legacy startup reconciliation enabled. The separate staged TEST app is unchanged.

ACL checks the authenticated tenant and management permission before
changes. Enforcement uses a fresh ordered snapshot and rejects invalid
responses. Directory delivery authenticates the producer and requires a
matching committed receipt. Other stores still need the synchronous pool.
