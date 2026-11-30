# Release compatibility

The owner stable runtime workflow binds an existing authorized version tag to its
source revision and a successful main-image qualification at that revision.
Before publication it checks the OpenAPI contract exported from the qualified OCI image against the most recent immutable stable
runtime on the same major line. The release metadata binds the baseline to its
source tag and manifest digest. An existing stable version can only be retried
with the same qualified image.

The first release of a major line uses the owner-qualified candidate. Consumers
admit published version tags in their own release workflows.

See [Releasing](releasing.md) for deployment channels and publication authority.
