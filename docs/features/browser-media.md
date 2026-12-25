# Browser media authority

The [s3r.ch browser contract](https://github.com/hyperme-sh/spanopticon/pull/250)
uses [Plane journals](https://github.com/hyperme-sh/plane/blob/main/docs/features/acl-journals.md)
for protected media and groups. Follow the
[delivery order](https://github.com/hyperme-sh/docs/blob/main/architecture/delivery-shapes.md)
when enabling these routes.

Select version 4 in the existing media, group wrap and allocation binding
files. Each binding has the tenant UUID, Keycloak subject, SEA reader
principal, protected Plane source UUID in `source`, HTTPS storage origin
and private storage key file. Omit database files. Keep existing allocation
policy and issuer fields, including the separate retirement key file for
media allocation. Media delivery uses allocated wraps. All readers in a
tenant share the same protected source and Storage configuration.

Enable only with the configured Plane journal transport and an active issuer
credential binding. The browser must match the exact subject, tenant, reader
and source. A missing, mismatched or local binding fails closed. Every
browser operation requires `acl:media:read`. Owner and group commands,
allocation, publication and consent changes also require `acl:media:write`.

ACL verifies signed commands and checks the credential authority digest,
catalog digest, document checkpoints and owner policy before returning
authorized entries. Reads and writes share the same conditional commit.
A changed catalog, head, allocation or time invalidates the decision.
Refresh on conflict and reconcile uncertain writes before resubmitting.
Ciphertext stays with Storage. Browser requests never select the source,
pass a service credential or run SQL.
