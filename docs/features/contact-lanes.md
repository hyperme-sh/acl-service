# Plane contact transport

For [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md),
the full ACL runtime sends [contact lane](../contact-lanes.md) and
[first-contact](../first-contact.md) storage operations to
[Plane migration 0071](https://github.com/hyperme-sh/plane/pull/97).
The public API still accepts opaque bytes and returns SHA-256 message IDs.
ACL verifies the channel, lane, digest and size before returning messages.

The private HTTPS origin is `HYPERMESH_PLANE_URL` or `PLANE_SERVICE_URL`.
Only the dedicated `PLANE_ACL_LANES_TOKEN` bearer accompanies lane calls.
Missing bindings or invalid responses yield 503. No SQL fallback exists.
Plane capacity exhaustion maps to 429 with a 60-second retry interval.

Existing SQL messages are not copied. A switch with unexpired legacy rows
would hide them and split quota accounting across versions. Coordinate the
switch of both routes with Plane readiness and the seven-day retention window.
The separate staged TEST app remains unchanged.
