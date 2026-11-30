# Release compatibility

The owner stable runtime workflow binds an existing authorized version tag to its
source revision, the candidate contract hash, a successful tag version check,
and successful main-image qualification at that revision.
Before publication the owner checks the tagged package contract against the
files installed in the qualified image. This includes the first release of a
major line. When a previous stable OCI tag exists on the same major line, the
owner checks the OpenAPI contract against that image and confirms its manifest
and source revision. Patches also compare the installed package and admission
files, including the native verifier and admission dependency declarations. An existing stable version can
only be retried with the same qualified image.

Consumers admit published version tags in their own release workflows.

The publisher selects the retained image by the qualification run's tag,
verifies its recorded manifest digest, and promotes the verified snapshot.

See [Releasing](releasing.md) for deployment channels and publication authority.
