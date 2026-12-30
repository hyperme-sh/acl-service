# Browser forum graphs

The browser statement and delegation routes support snapshot and append
for explicitly bound owner-chain forums. The authenticated tenant, current
SEA principal and source come from the [issuer lookup](issuer-credentials.md).
No browser input can select a different tenant or source.

Set `S3RCH_ACL_FORUM_BINDINGS_FILE` to an absolute private regular file.
Use a version 1 JSON object with a `bindings` array of up to 64 entries.
Each entry has exactly these fields.

| Field | Binding |
| --- | --- |
| tenant, source | Canonical nonzero UUIDs matching the protected Plane domain |
| principal | Stable SEA public principal eligible for this graph |
| scope | Provisioned statement scope in the URL |
| forum | Exact parent forum ID already present in the scope document |
| audience | Canonical HTTPS origin for this forum's agent delegations |

The same domain and scope must use one parent forum and audience. A binding
allows access to the whole provisioned scope subject to the route permission.
Do not combine unrelated audiences or separately private forums in one scope.

The service uses [Plane's journal contract](https://github.com/hyperme-sh/plane/blob/main/docs/features/acl-journals.md).
The packaged verifier resolves the current key against the protected owner
floors before checking signatures and graph rules. The browser may append
only as its verified principal. Statement and delegation fences differ.
A write preserves previously admitted rotations and cancellations.
Plane confirms the same authority, revision, checkpoint and floors before
ACL returns a result. On conflict discard the decision and read again.

### Owner operations

Browser statement writers POST create with evaluatedAt, forum and two rows
(sequence-one dual-signed rotation then ownership). ACL checks current credential
history, native signatures and the resulting floor before private Plane initialization.
Rotate requires evaluatedAt, the snapshot fence, the next rotation and optional
re-signatures of existing authority. The guarded commit retains cancellations.

Only TEST can enable S3RCH_TEST_SQUAD_CREATION=true. The reserved scope is
squad_ followed by lowercase SHA-256 hex of the enrolled SEA public key, an
underscore and the same random 32 hex suffix as the owner-bound forum ID.
The tenant and issuer are fixed. Existing explicit grants remain outside this namespace.

PLANE_ACL_CREDENTIAL_ORIGIN can select a dedicated private HTTPS origin for
credential reads and observations independently of the general Plane endpoint.

The TEST Keycloak mapper reaches /internal/issuer/credential on the internal
TLS listener. Its dedicated API key selects only the test-s3rch-keycloak
credential binding and pinned OIDC issuer. Browser tokens and cookies are
rejected there. The public credential-source read still requires its normal scope.

For an existing TEST Squad a different principal needs a current owner-signed
see grant to read and a post grant as well to append. ACL derives the creator
from the protected forum and checks the scope before admission. These grants
cannot create, rotate or access delegation operations.

With S3RCH_ACL_ENROLLMENT_ISSUER set, credential reads and observations use
the indexed Auth account for the configured issuer, tenant, client and subject.
The private Squad request also binds the authenticated reader and their current
checkpoint. The append fence covers the protected journal and its signers.
The verifier work limit applies to a single graph, independent of tenant size.

For issuer-scoped Squad creation and read-only statement snapshots, one
verifier process checks the signed graph and independently resolves the
owner against the protected rotation floor. Creation resolves only the
retained rows. Snapshots resolve the stored rows. Both checks use the
requested evaluation time. The fence includes that timestamp so changing
the time requires a fresh snapshot. No authority is cached between requests.

For create, rotate, snapshots and appends the handler timeout is three
seconds. Each request evaluates once. ACL and [Plane](https://github.com/hyperme-sh/plane/pull/197)
require `evaluatedAt <= now < evaluatedAt + 10`. The exclusive deadline
also respects token expiry, trust and journal policy limits, grant boundaries
and active delegation expiry. ACL checks before writes and before returning
reads. Plane checks inside the transaction. A changed decision requires a
fresh snapshot. After a successful write ACL validates the returned state
without repeating the operation or rejecting it for response latency.

With TEST Squad creation enabled, the ACL process keeps at most two
unused Node verifiers ready for credential claims and browser graph checks.
They load code before receiving any request. Each child reads one complete
input from its private pipe and exits. No child, key material or verification
result is reused. A cold start or an empty reserve uses a fresh child.
The same clock, signature, floor, timeout and reauthorization checks apply.

See [Squad decision deadlines](https://github.com/hyperme-sh/docs/blob/main/design/squad-agent-workers.md#squad-decision-deadlines) for the shared timing and commit rules.
