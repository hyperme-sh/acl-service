# Publishing acl-service

A push to main builds and checks one Linux image. The build sends just that
image to the Infra-managed local reusable publisher as a one-day Actions
artifact. The publishing job checks the source revision without running the
image or checking out the repository.

Configure `ACR_NAME` (bare registry name), `AZURE_CLIENT_ID` and
`AZURE_TENANT_ID` in @back$acl-azure-release`. The publisher increments
the highest stable Git patch, excluding prereleases, and publishes
`ghcr.io/hyperme-sh/acl-service` and `<registry>.azurecr.io/acl-service`.
It verifies the version digest in both registries before creating the Git
tag and moving `latest` on current main. Rerun a failed publishing job
within the same run. Existing conflicting versions fail closed.

No manual version dispatch is needed. Production promotion is separate.

GHCR paths use lowercase names. An existing OCI index or Docker manifest list
occupies its version. The publisher skips that patch without replacing it.
