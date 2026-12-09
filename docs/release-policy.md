# Release compatibility

The owner stable runtime workflow binds an existing authorized version tag to its
source revision, the tagged ACL package version, a successful tag version check,
and successful main-image qualification at that revision.
Before publication the owner checks the source files and dependency declarations from a separate checkout of the exact tagged Git revision against the files and metadata installed in the qualified image. This includes the first release of a
major line. When a previous stable OCI tag exists on the same major line, the
owner checks the OpenAPI contract against that image and confirms its manifest
and source revision. Patches also compare the installed package and admission
files, including the native verifier and admission dependency declarations. An existing stable version can
only be retried with the same qualified image.

For the v0.1.1 to v0.1.3 transition, the four signed network-history routes
may be added. Existing OpenAPI operations still undergo the normal comparison.
The release checker matches both complete package and admission inventories
to this pair of source revisions, including the native verifier. v0.1.2
has no published stable OCI image. Other patch transitions retain byte equality.

Consumers admit published version tags in their own release workflows.

The publisher selects the retained image by the qualification run's tag,
verifies its recorded manifest digest, and promotes the verified snapshot.

See [Releasing](releasing.md) for deployment channels and publication authority.

The [historical qualification archive](https://github.com/hyperme-sh/acl-service/tree/48e3f3ee5deda8e6980acc8610e65fcb5d1782c6/releases) records the prior candidate, published artifacts and their CI provenance.
