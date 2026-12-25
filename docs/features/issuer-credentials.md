# Issuer credential lookup

Bind the dedicated issuer service subject in `SOCIACL_CREDENTIAL_BINDINGS_FILE`
with exactly `tenant`, `subject`, `issuerSource` (the protected source UUID)
and `policyFile`. Keep the existing matched tenant and service scope checks
from the [credential source](../credential-source.md). Never grant that scope
to browser users. The binding fixes the response type. The caller cannot
select a broader result.

ACL uses the configured HTTPS Plane origin and `PLANE_ACL_CREDENTIAL_TOKEN`
for the [Plane operations](https://github.com/hyperme-sh/plane/issues/56).
The native verifier resolves all eligible links and validates current heads.
A unique current match and a successful conditional floor update in the
same evaluation second are required. There is no retry or local database fallback.

The existing read endpoint returns only version 1, tenant, source, evaluatedAt,
the exact credential selector, principal and currentKey to that subject.
The issuer discards the selector and publishes only the two SEA keys.
See [delivery order](https://github.com/hyperme-sh/docs/blob/main/architecture/delivery-shapes.md).

For installations with a private listener dedicated to credential history,
set `PLANE_ACL_CREDENTIAL_ORIGIN` to its HTTPS origin. Only the credential
read and observe operations use this setting. Other Plane traffic keeps its
existing URL. An absent setting retains the shared Plane origin behavior.
An empty or invalid setting refuses the binding.
