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
