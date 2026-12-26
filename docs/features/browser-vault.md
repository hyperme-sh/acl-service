# Signed browser vault

The [HM-041 Plane boundary](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md)
applies to credential resolution. This endpoint implements the
[Spanopticon signed vault contract](https://github.com/hyperme-sh/spanopticon/blob/main/docs/s3rch-interfaces.md#signed-vault).

Send `POST /api/v1/acl/sociacl/vault` with [browser authentication](browser-access.md),
the browser Origin and an application/json body containing exactly `op`, `sig`
and `bytes`. Follow the [client signing contract](https://github.com/FyberLabs/s3r.ch/blob/master/lib/vault-api-contract.ts).
The current owner key signs the compact JSON transcript using SociACL
`signForumBytes`. Operations last up to 60 seconds. The body limit is 12 MiB.
Each worker admits one upload per configured owner, up to four at a time.
The upload deadline is ten seconds. Two backend slots are reserved for
fully admitted operations.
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

## Publishing a revision

Use fresh vaults only. ACL uses the existing private Plane journal origin and
credential described in [browser access](browser-access.md). Plane's
[private ACL journal](https://github.com/hyperme-sh/plane/blob/main/docs/features/acl-journals.md)
is the sole source of published revisions. An absent pointer returns null.
Missing or corrupted ciphertext for a published pointer fails closed.

ACL first checks the expected head revision. It stages ciphertext in Storage
with `If-None-Match: *`. The record key is the lowercase SHA-256 hex digest of
four UTF-8 strings joined by NUL bytes, in this order.

1. `s3rch-vault-candidate-v1`
2. The vault ID
3. The object ID or the literal `head`
4. The ciphertext SHA-256 hex digest

If the record exists, ACL verifies its digest before reuse. It refreshes
authority before each Storage request and before publication. ACL sends the
digest, current authority digest, signed expected revision and earliest
expiry of the signature, bearer and policy to Plane. Plane publishes the
reference atomically with checks on the current authority and revision.
A conflict returns 409. Unpublished candidates may remain in Storage and are
unreachable through the browser API. Replacing a head leaves the older
ciphertext in Storage. ACL never falls back to old record addresses.

ACL verifies every read against the published digest and rechecks authority
before returning data. If a response is lost, read the head before retrying
because publication may already have succeeded.
