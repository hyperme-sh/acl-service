# Preparing a retained ACL runtime

Preparation stages the already-qualified Docker archive. It does not load the
image, contact service dependencies, change infrastructure, publish a registry
image, create a version tag, or publish a release. Tag/release actions still need
the user's explicit approval. No GitHub reviewer or branch-protection settings
are needed.

## Verified starting point

Main run [42044558890](https://github.com/hyperme-sh/acl-service/actions/runs/42044558890)
at `8dd6d1a8d3009601cd065ee10e2b53a7e8757ca7` passed candidate, source, package,
image and independent runtime-replay checks. Its `tested-runtime` artifact ID is
`13422987993`; GitHub's ZIP digest is
`sha256:d59c7b048243f91054175afeb6daa2853128da5a274efb01eed3edee8d07c9f6`.
The retained archive was downloaded, digest-checked and successfully staged with
live run/artifact/job metadata. This is historical evidence, not an instruction
to select that source for deployment or a permanent artifact-retention promise.

## Read-only preparation

Use Python 3.11 or later and an authenticated GitHub CLI with read access to the
private repository and Actions artifacts. Select an exact successful main-push
run, artifact ID and full source SHA explicitly; no latest-release lookup occurs.
Run the verifier from the trusted ACL checkout or use its absolute script path
from a private working directory you control.

```sh
python3 scripts/prepare_runtime_artifact.py \
  --run-id RUN_ID --artifact-id ARTIFACT_ID --revision FULL_SOURCE_SHA \
  --output acl-prepared-runtime
```

Choose a new output directory under the current working directory. Its parent
must exist and resolve inside that working directory. To reuse a ZIP
already downloaded from Actions, add `--archive-zip /path/to/artifact.zip`; this
still checks it against live GitHub metadata and the API digest.

The tool requires owning main-push qualification, exact source/artifact origin,
an unexpired digest-bound artifact, and successful candidate/source/package/image/
runtime-replay jobs. It verifies the ZIP before unpacking only the two expected
regular files. It then rechecks the runtime receipt, archive checksum, image
identity chain, source and producer attempt. Mixed-attempt evidence is rejected;
this first implementation requires a complete successful producer/replay attempt.
A missing or expired artifact cannot be replaced with a rebuild under old proof.

Output consists of `runtime.docker.tar`, `runtime-provenance.json`, and
`preparation.json`. The last file records the verified GitHub run/job/artifact
identities and explicitly says `prepared-only`. It is not authority to deploy,
publish or establish a stable baseline. The local image ID and config digest
remain distinct from registry publication evidence.

## Remaining test-deployment acceptance

The network-disabled HTTP replay fixture compares installed runtime bytes and
exercises authorization boundaries with synthetic dependencies. A separate
startup check now enters the real application lifespan on a newly created internal
Docker network. It migrates an owned PostgreSQL database, verifies HTTP readiness
and rejection of missing/malformed credentials, and exercises the real PostgreSQL
publisher and user-created consumer for two synthetic tenants. Restart and
redelivery checks verify durable policies and continued event processing.

Run it only against an already-loaded, verified local image ID:

```sh
python3 scripts/check-runtime-startup.py sha256:EXACT_LOCAL_IMAGE_ID
```

It accepts no existing database URL or external service credentials, publishes no
host ports, mounts only its probe read-only, and removes its containers/network.
The PostgreSQL image uses the same `postgres:16-alpine` dependency as existing
integration checks; application containers are read-only with a temporary /tmp.
No package version, tag, registry publication or host configuration is changed.

This fixture deliberately uses a disposable admin database role for migrations
and event setup. It does not qualify production RLS privileges, external OIDC/JWKS
trust, Service Bus transport, deployed consumer interoperability, or a public
service endpoint. Separate existing RLS tests and future live acceptance retain
those boundaries. The real retained artifact from run 42051184287 at source
`cae3d1fcd41452cdb22cfb6f95009a6a51b4f796` passed these startup/restart checks
locally without rebuilding; automatic execution follows this change's merge.

Before selecting an actual test runtime, prepare an isolated tenant/data scope,
the owning database and migration contract, verified auth/tenant configuration,
and the event publisher/user-created consumer configuration used by app startup.
Use existing infra/config secret delivery; do not embed credentials in the image,
archive or preparation record. Witness publication/keyring settings must retain
their existing trust boundaries and remain unconfigured unless intentionally tested.

Live acceptance must exercise startup/readiness, authenticated same-tenant
administration, cross-tenant and forged-identity rejection, durable policy effects,
and event processing using the selected runtime identity. A health response,
fixture replay or archive checksum alone does not close those gates. The owning
infra test target and any eventual registry publication/deployment adapter remain
separate work; this script performs none of them.

### Adapter coverage versus the service contract

The owned PostgreSQL startup probe qualifies one concrete persistence/event
adapter. It is not a requirement that every deployment use PostgreSQL. Policy
operations use `PolicyStore`, with shared in-memory/PostgreSQL contract tests;
the probe selects its event publisher through the transport factory. Direct
SQL inspection is adapter-specific evidence only. Remaining SociACL repositories
and database middleware have not yet been converted to replaceable storage APIs.

## Static analysis settings

`sonar-project.properties` ignores the path-traversal taint rule for the operator
command-line tools listed there, because their path arguments name the operator's
own files. The startup check mounts a size-capped tmpfs (`rw,nosuid,nodev,size=32m`),
the same options as the runtime compatibility check. Package installs in CI and image builds use `--no-build`,
`--only-binary :all:` or `--ignore-scripts` wherever the install is wheels-only;
the two source-tree syncs in `scripts/check-package.sh` and
`scripts/check-postgres.sh` build this checkout and carry a justified NOSONAR.
