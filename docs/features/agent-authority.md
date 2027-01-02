# Current Squad agent authority

[Auth](https://github.com/hyperme-sh/auth-service/issues/173) POSTs
`{forum, delegationId}` to `/api/v1/acl/sociacl/agent-authority/read`.
Use the existing tenant API key exchange through Edge. Require
`acl:delegations:read`, the exact `S3RCH_AGENT_ACL_SUBJECT` and
`S3RCH_SPANOPTICON_TENANT_ID`. No browser or agent calls this operation.

Configure the existing [issuer binding](issuer-credentials.md) through
`S3RCH_ACL_ISSUER_SUBJECT` for its protected source and trust policy.
Keep the Auth caller distinct from the issuer. Set `S3RCH_AGENT_FORUM_SCOPE`,
`S3RCH_AGENT_PARENT_FORUM` and `S3RCH_AGENT_AUDIENCE` to the provisioned
owner-chain journal, its parent forum ID and canonical HTTPS site origin.

Read and confirm through [Plane](https://github.com/hyperme-sh/plane/pull/63)
using the [journal settings](browser-access.md). Verify the current forum
owner, audience, signed delegation, cancellations and owner floors at
`evaluatedAt`. A standalone agent key requires no new enrollment.
Each lookup returns version 1, tenant, source, scope, audience, evaluatedAt,
forum, delegationId, principal, agent, scopes and expiresAt. Auth must
still verify possession and consume the single-use challenge in Storage.
Do not release a credential after an error or authorize object access
with the delegating owner's permissions.

## Staged TEST Squad journals

With TEST Squad creation enabled, the authenticated owner can snapshot and
append delegation rows using the existing browser scopes and journal fences.
Plane uses POST `/api/v1/acl/sociacl/agent-authority/{scope}/snapshot` with
`forum` and `delegationId`. Set `S3RCH_PLANE_ACL_SUBJECT` to `test-s3rch-plane`.
The private 8446 listener maps this POST to `/internal/plane/{scope}/snapshot`.
Only the svc-plane bearer with acl.squad.lookup for acl
authenticates that read. Missing configuration
denies access. This service cannot append or advance floors. ACL checks the
forum against the partition and returns only the requested active signed
grant after confirming the journal is unchanged. Requires hyperme-sh/plane#165.

Plane-only snapshots return currentKey from the verified owner chain alongside the original principal and signed record. Missing or invalid issuer configuration or S3RCH_PLANE_ACL_SUBJECT is a service configuration error. Logs name the variable only.

See [Squad decision deadlines](https://github.com/hyperme-sh/docs/blob/main/design/squad-agent-workers.md#squad-decision-deadlines) for agent floor updates and read-only Squad confirmations.
The private snapshot POST accepts svc-plane with acl.squad.lookup for acl. The TEST tenant, journal selector, non-browser boundary and resolver limits remain in force. Set KEYCLOAK_ISSUER and KEYCLOAK_JWKS_URL for the deployment. See [HM-044](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md).

The package and its transitive dependencies resolve the same [Identity source](https://github.com/hyperme-sh/controlplane-identity/pull/81) through the root uv override. The lock records the exact revision for development builds.

The service and its transitive dependencies use the [Identity v0.16.2 Git tag](https://github.com/hyperme-sh/controlplane-identity/tree/v0.16.2). The Python distribution at that tag reports 0.16.1.

Private Squad lookups charge verification work to the connecting peer. Only authenticated lookups consume the Plane subject quota. Both use the existing ACL rate setting.
