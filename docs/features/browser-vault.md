# Signed browser vault

The [HM-041 Plane boundary](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md)
applies to credential resolution. This endpoint implements the
[Spanopticon signed vault contract](https://github.com/hyperme-sh/spanopticon/blob/main/docs/s3rch-interfaces.md#signed-vault).

Send `POST /api/v1/acl/sociacl/vault` with [browser authentication](browser-access.md),
the browser Origin and an application/json body containing exactly `op`, `sig`
and `bytes`. Follow the [client signing contract](https://github.com/FyberLabs/s3r.ch/blob/master/lib/vault-api-contract.ts).
The current owner key signs the compact JSON transcript using SociACL
`signForumBytes`. Operations last up to 60 seconds. The body limit is 12 MiB.
Writes carry up to 8 MiB of ciphertext in canonical base64 with its SHA-256
digest in the operation. Reads send null bytes.

| Action | Scope | Address and condition | JSON result |
| --- | --- | --- | --- |
| read | acl:vault:read | vault ID | bytes and revision, or null |
| write | acl:vault:write | vault ID, null expected to create or the previous revision to replace | revision |
| getObject | acl:vault:read | ciphertext digest | bytes or null |
| putObject | acl:vault:write | ciphertext digest, immutable | ok set to true |

Configure ACL through Infra config. Set `S3RCH_ACL_VAULT_POLICY` to a JSON
object with `tenant` (the Edge UUID), `origin` (the exact HTTPS browser origin
without a trailing slash), and `owners` (a map from 64-character lowercase
hex vault IDs to stable SEA principals). Keep vault assignments permanent.
Use `S3RCH_ACL_VAULT_STORAGE_ORIGIN` for the private HTTPS Storage gateway
origin and `S3RCH_ACL_VAULT_STORAGE_API_KEY` for its tenant service key with
only storage:vault:read and storage:vault:write. The gateway exchanges the
service key for a Storage session. Keep this credential out of browser config.

ACL rechecks Plane authority before each Storage call and before releasing
the response. Storage checks the quoted revision atomically on replacement.
A head conflict returns 409. On a lost response, read the head before retrying
because the write may have committed. Objects use the vault-scoped hash from
[the scoped store](https://github.com/FyberLabs/s3r.ch/blob/master/lib/vault-scoped-store-server.ts).
A duplicate upload succeeds only after ACL verifies the stored digest.
