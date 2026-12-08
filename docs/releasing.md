# Releasing acl-service

Releases for this service are container images, tagged with channel or version tags only. There is no Python package, wheel, or prepared-snapshot distribution.

- TEST uses the `:test` channel tag.
- Production uses a version tag, and the `:prod` channel tag as the moving alias. The publisher verifies the version tag against the qualified digest.

Public container publication and the remaining Apache repositories are tracked in [FyberLabs/infra#993](https://github.com/FyberLabs/infra/issues/993).

Pull-request and `main` checks still build and test the source, including any clean-source or secret scan already in those jobs, and then discard temporary distribution files. They do not retain or publish package artifacts.

The owner stable runtime workflow verifies the requested version tag, a successful
qualification run for that source, and [release compatibility](release-policy.md)
before publishing the OCI version.

## Owner release order

Every step is run by the owner, and each is owner-approved for that exact version.

1. Tag the version on `main`.
2. `Version authority` (`.github/workflows/version-policy.yml`) runs on the tag.
3. `Publish stable OCI runtime` (`.github/workflows/publish-stable-runtime.yml`) promotes the image. After promotion its `release` job creates the GitHub release `ACL <version>` on the existing tag and attaches the runtime record as `runtime.json`. A rerun succeeds when the release already carries an identical `runtime.json`, uploads it when the release has none, and fails when the existing `runtime.json` differs. It never moves a tag or overwrites an asset.
4. `Publish the protected ACL runtime to Azure` (`.github/workflows/publish-azure-runtime.yml`) reads that release's `runtime.json`.
5. Infra `deploy-production-acl-pooler.yml` in FyberLabs/infra deploys the production ACL revision from the same release.
