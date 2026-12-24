# Releasing acl-service

Releases for this service are container images, tagged with channel or version tags only. There is no Python package, wheel, or prepared-snapshot distribution.

- TEST uses the `:test` channel tag.
- Production uses a version tag, and the `:prod` channel tag as the moving alias. The publisher verifies the version tag against the qualified digest.

Public container publication and the remaining Apache repositories are tracked in [FyberLabs/infra#993](https://github.com/FyberLabs/infra/issues/993).

Pull-request and `main` checks still build and test the source, including any clean-source or secret scan already in those jobs, and then discard temporary distribution files. They do not retain or publish package artifacts.

The owner stable runtime workflow verifies the requested version tag, a successful
qualification run for that source, and [release compatibility](release-policy.md)
before publishing the OCI version.

## Azure registry configuration

Set `ACR_NAME` in the `acl-azure-release` GitHub environment
before publishing. Use the registry name alone, without `.azurecr.io` or an image
path. Publication stops if the name is missing or malformed.
