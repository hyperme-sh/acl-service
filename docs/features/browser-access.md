# Browser access to ACL collections

For [the s3r.ch API cut](https://github.com/hyperme-sh/spanopticon/issues/245),
use the Edge bearer routes under `/api/v1/acl/sociacl/`. Configure the same
`S3RCH_SPANOPTICON_TENANT_ID` at Edge and ACL. Include `s3rch-web` in the
Keycloak client and audience settings for these services. ACL requires a
verified Bearer token with that authorized party and audience, the configured
issuer, subject, principal and currentKey. The single tenant header supplied
by Edge must match the configured UUID and any signed tenant claims.

Set `S3RCH_ACL_ISSUER_SUBJECT` to the existing private
[issuer binding](issuer-credentials.md) subject. ACL resolves the OIDC
credential again on each request and requires both SEA keys to match.
Set `PLANE_ACL_JOURNAL_TOKEN` separately for the private HTTPS
[Plane journals](https://github.com/hyperme-sh/plane/pull/63).
Set `PLANE_ACL_JOURNAL_ORIGIN` to a private HTTPS origin when the general
Plane URL is HTTP or serves a different listener. An invalid override fails
closed. Without the override, the general origin must use HTTPS.
A missing binding, changed authority or expired evaluation fails closed.
Keep signing and recovery keys on the client.

| POST collection | Browser permissions |
| --- | --- |
| contacts/config and contacts/read | acl:contacts:read |
| contacts/write | acl:contacts:write and the owner's signature |
| [statements and delegations](browser-graphs.md) | acl:statements:read or acl:delegations:read for snapshot, corresponding write scope for append |
| [media](browser-media.md) | acl:media:read plus the operation's existing permissions |
| [vault](browser-vault.md) | acl:vault:read or acl:vault:write and an active owner signature |

Vault permissions grant no access to other collections. Reject any other ACL
scope. The credential-source endpoint, publication, administrative and test
operations stay unavailable to browser tokens. Enrolled readers may read
public descriptors. Only the owner may read a contact vault or write either
document. ACL verifies the existing signed contact format and confirms the
revision and authority with Plane before returning data.

## Staged TEST runtime

With `PLANE_STARTUP_MODE=staged`, `S3RCH_TEST_SQUAD_CREATION=true` enables
the private Keycloak credential lookup and browser Squad statement operations
for the TEST issuer and tenant. Both use the same Plane credential binding.
The browser still needs verified SEA claims and the operation's scope.
The private lookup still requires its separate issuer credential.
Staged mode refuses PostgreSQL bindings before opening settings, keeps
general readiness false and leaves other ACL collections unavailable.

### TEST Squad authority windows

For TEST creation and append, a credential lookup crossing a UTC second
can restart once before journal access. ACL checks the fresh projection
against both bearer keys. Creation only carries the identical signed input
forward when binding started in the requested second. Delegation snapshots
and appends check the owner floor and signed graph in one single-use verifier.
The original fence remains mandatory and ACL never retries a delegation commit.
