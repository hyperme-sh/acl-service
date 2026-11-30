# Release compatibility

The owner stable runtime workflow binds an existing authorized version tag to its
source revision, the candidate contract hash, a successful tag version check,
and successful main-image qualification at that revision.
Before publication it checks the OpenAPI contract exported from the qualified OCI image against the most recent published stable
OCI version on the same major line. The baseline manifest is verified against
the OCI package inventory and the revision of its matching source tag. An existing stable version can only be retried
with the same qualified image.

ACL patch releases also compare the complete declared package contract with the
previous tagged contract and verify both package file manifests against the OCI images so manually parsed request handlers remain covered.

The first release of a major line uses the owner-qualified candidate. Consumers
admit published version tags in their own release workflows.

See [Releasing](releasing.md) for deployment channels and publication authority.
