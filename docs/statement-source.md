# Trusted signed statement source

`admission.statement_source.StatementSource` implements the source required by
s3r.ch #279/#389. It colocates graph rows and policy with ACL's exclusively
admitted identity history in a tenant-owned database. SQLite is a single-host
owner adapter. Every identity writer must use the same HistoryStore. Imported
peer histories cannot establish completeness.

The PostgreSQL backend uses the existing ACL database with separate protected
history and checkpoint schemas. It locks the source markers and commits both
schemas in one transaction. Restoring either schema alone leaves a mismatch
and refuses reads and writes. Keep checkpoint restores independent from history
restores.

An operator provisions a new empty graph with a fixed forum, independently
trusted witness policy, policy expiry and an explicit exclusive-from-creation
graph grant. Provisioning rechecks that grant at commit. It neither enrolls an
identity nor imports ACL rows. Signed initial forum ownership and direct see/post
grants are admitted using `append(..., statement_only=False)` by trusted operator
code. There is no public bootstrap, policy-update or identity-enrollment route.
The initial graph supports signed object, direct see and direct post records,
including signed cancellations (`stated: 0`). Group rules are refused rather
than treated as implicit membership. The original signed rows are retained. Exact signed retries are deduplicated by
kind, canonical address and signing bytes after every candidate signature has
been verified. A duplicate-only append preserves the fence and retained quota.

Each read resolves all enrolled chains using the pinned SociACL verifier and
service-selected policy. Valid forks, expired policy and incomplete history
refuse the operation. The response is the s3r.ch `ForumAuthoritySnapshot` plus
an opaque fence. The fence binds tenant, graph, evaluation second, policy/graph
revision and complete identity authority digest, including monotonic floors.
A write checks it under the same source write lock, verifies the new signatures
and current direct forum access, and checks the evaluation second immediately
before commit. Identity, cancellation, policy or graph changes invalidate it.

The two additional tables in the authority database contain tenant binding and
graph documents. Protected deployments keep each graph's revision/content digest
in `statement_checkpoints` in the independent freshness database, updated in the
same attached transaction. Ledger-only graph rollback is rejected. Restoring both
stores together remains outside the independent-checkpoint guarantee. Missing
checkpoints are not automatically repaired from the ledger.

For PostgreSQL, provision the empty schemas through
`provision_empty_statement_source` before enrolling the signed roster and
provisioning the graph. It refuses existing schema names. Runtime bindings
use the existing `SOCIACL_STATEMENT_BINDINGS_FILE` and the same `tenant`,
`subject`, and `scope` fields. Select the source with
`postgresFile` in place of `historyFile` and `freshnessFile`. The referenced
private file uses version 1 of the existing PostgreSQL source format with
`tenant`, `source`, `databaseUrl`, `historySchema` and `checkpointSchema`.
Startup verifies the source markers, graph and checkpoint without provisioning
or rewriting data. Give the serving SQL role only access to its two schemas
and the statements it needs.

## Authenticated transport

The app factory accepts an immutable mapping of `(tenant UUID, authenticated
service subject, scope)` to `StatementBinding`. This is a private service binding;
browser identities do not select an arbitrary graph or source. Runtime transport
requires a source using independent authority checkpoints and the real verifier.
No binding means 503; an unrelated subject or tenant gets 403.

POST `/api/v1/acl/sociacl/statements/{scope}/snapshot` takes only
`{"evaluatedAt": <integer>}`. POST `.../append` takes `evaluatedAt`, `fence` and
`rows`. Append returns `{"ok": true}`. A changed fence/deadline is 409 and requires
a fresh read and authorization; writes are never automatically retried.
Responses are private and noncacheable. Both requests require the existing
verified bearer and matching `X-Tenant-ID`. Snapshot requires
`acl:statements:read`; append requires `acl:statements:write`. The dedicated
service key must have those scopes as well as the explicit source binding.

For a sealed PostgreSQL owner-chain binding, the snapshot reads the protected
history and checkpoint in one read-only repeatable transaction. The
evaluation second is still checked through commit. The returned fence
continues to bind the statement scope and verified identity digest, which an
append rechecks under the source write lock.

TEST s3r.ch exchanges use `POST .../owner-chain-resolve` with
`{"evaluatedAt": <integer>, "key": "<SEA signing public key>"}`. Only the
sealed s3r.ch service binding with `ownerChainResolve: true` and
`acl:statements:resolve-owner-chain` can call it. ACL reads the signed
history and both floor copies under the same source lock, resolves a unique
current key, applies the monotonic compare-and-set, and reads both copies
back before commit. The exact evaluation second and protected authority
digest still fence the transaction. A stale floor or elapsed evaluation is
409. A successful match returns `evaluatedAt`, `principal`, `fence`,
`before`, and `floor`. An unmatched key returns a null principal with no
floor change. ACL issues no human session.

HTTP input is bounded to 70,000 bytes and two concurrent backend operations.
Timeouts retain capacity until the backend thread stops. Each source append is
at most 65 rows/64 KiB; retained rows are bounded to 1,024 and snapshots to 4 MiB.
The source checks the deadline at commit even when the HTTP caller times out.
A lost response can be ambiguous: reread before resubmitting signed rows.

`replace_policy` is operator-only, checks explicit authorization at commit and
increments the graph revision. Deployment supplies authenticated policy and
exclusive graph enrollment; request JSON cannot supply either. The API does not
mint grants, sessions, private keys or a claim that an arbitrary Gun view is
complete. Gun may carry the same signed records as a transport.

Unit transaction cases use a stub verifier. Cryptographic owner/consumer and HTTP
contracts run in CI. This adds the source contract; s3r.ch consumer activation
and removal of the legacy assignment journal require their own changes.

Statement appends also enforce a retained per-principal share under the same
history fence: at most min(128, floor(512 / enrolled principals)) statement
object/see rows and min(256 KiB, floor(2 MiB / enrolled principals)) encoded bytes.
Expired and cancelled rows still count. Verified duplicate-only retries consume
no additional share. Administrative forum/grant records use the separately
bounded operator path except for the contributor pair below. Identity enrollment changes the denominator and therefore
invalidates old fences; existing rows are never discarded to reclaim capacity.

## Signed rooms under the fixed forum

The same append boundary admits `room_` objects owned by a currently enrolled
principal with both direct see and post on the provisioned parent forum. This
adds application objects within the existing scope. The room operation cannot create
a scope, bootstrap a forum, enroll an identity or change parent grants. Object ownership,
room see grants and room post grants remain owner-signed. A room grant must have
an existing or same-append signed ownership record. Active see recipients must
currently see the parent; active post recipients must also currently post there.
Grant validity is bounded to one hour. Signed cancellations remain admissible for
former recipients while the owner still has current parent write access.

Room object, see and post rows share the statement writer's retained row/byte
quota, and each principal may retain at most 32 room ownership objects. Existing
cancellations and expired rows continue to count. The same protected CAS fence
covers all identity and parent authority checks. Consumers must check current
parent see/post as well as current room rights on every message read/write; a
child grant never bypasses revoked parent membership. This extension does not
make rooms public or add a room discovery endpoint.

## Squad contributor admission

For an owner-chain forum, the existing private append accepts exactly one
positive `see` grant and one positive `post` grant for the same enrolled
contributor on that bound forum. Both rows must be signed by its current owner
key. The source requires an existing ownership row that verifies with the
current key. Both grants use the same issuance time, at most 60 seconds old,
and expire exactly 24 hours after issuance. A competing retained row at the
same or a newer HAM state refuses the write. An identical signed retry within
the signing window preserves the fence.

Parent contributor rows share the owner's retained row and byte quota. The
operation uses the existing tenant, service subject, scope and graph fence.
It does not create a forum, enroll accounts, admit owner rotations or
cancellations, or combine contributor grants with child rows or Plane updates.

## Managed Squad artifact publication

On the existing PostgreSQL owner-chain statement binding with a
`delegationAudience`, set `planePublicationOrigin` to the canonical HTTPS
Plane gateway origin for that environment. The one binding serves the
subject's user-owned forums. The retired `forumCommit` configuration and
`forum-update` HTTP operation are gone.

`POST /api/v1/acl/sociacl/statements/{scope}/forum-publication` uses the
existing service credential and `acl:statements:write`. The request is the
[Plane publication envelope](https://github.com/hyperme-sh/plane/blob/6abb319d7fae9756bf00dff5275e77213681c3a3/products/hypermesh/docs/squad-forum-delegation.md#managed-artifact-publication)
with `bot_id` added. ACL uses its authenticated tenant for the signed
transcript and Plane's tenant header. The digest identifies the exact
artifact content submitted by the contributor. s3r.ch checks that digest
against the artifact before saving its revision.

ACL verifies the contributor signature, current see and post grants, and
the exact unexpired, unrevoked owner delegation in its protected source.
It releases the source transaction before calling Plane, which also reads
the delegation journal. Plane orders its decision against cancellation and
reassignment. ACL rechecks its local authority in a fresh protected
transaction before returning the same `{"version":1,"digest":"…"}` decision.
The operation writes no artifact content or project revisions.

Invalid or revoked authority returns 403. A stale or conflicting Plane
decision returns 409. An unavailable authority or mismatched upstream
response returns 503. A retry sends the same signed envelope and rechecks
both authorities. Plane retains the exact delivery and artifact-kind
decision for matching retries.


## Forum owner-chain floors

A fresh PostgreSQL statement scope can select `rotation_mode="owner-chain"`
at owner provisioning. Its private binding must declare
`"rotationMode": "owner-chain"`. Existing scopes use witnessed mode by
default. The source checks the mode against the independently checkpointed
scope before it attaches the binding.

After admitting the witness-attested genesis, the statement owner appends
`{kind: "owner-rotate", soul: <ownerRotateId>, record: <signed owner-rotate>}`
through the operator append path. Each rotation must carry the previous-key
and successor-key signatures. The statement verifier rejects witnessed
rotations in an owner-chain scope and uses the owner-signoff verifiers for
object, see and post rows. Snapshots return owner rotations in each account's
`rotations` array. The HTTP statement append route cannot enroll rotations.

For a bound PostgreSQL source, POST `.../{scope}/owner-chain-floor-read`
takes `{principal}` and returns `{initialized: true, floor}`. The floor is null when absent or
an object with `minSeq`, `headSeq`, and the lowercase hex `headId`.
POST `.../{scope}/owner-chain-floor-advance` takes
`{principal, expectedPrev, next}` and returns `{"ok": true}`. Use null for
`expectedPrev` when inserting. A stale predecessor, decreasing sequence or
replacement anchor at the same head sequence returns 409. Re-read the floor
and revalidate the signed chain before trying again.

The batch operations `owner-chain-floors-read` and `owner-chain-floors-advance`
accept `{principals}` and `{changes}`, respectively, with up to 128 unique
principals. The read returns `{initialized: true, floors}` in request order. The advance checks
all predecessors and commits all changes together. In a batch, two nulls
assert that a floor is still absent. Reads use `acl:statements:read`.
Advances use `acl:statements:write`. The existing authenticated tenant,
subject and statement-scope binding selects the protected source.

For a PostgreSQL binding whose previous consumer never retained floor rows,
set `initializeEmptyFloor: true` on its private statement binding. Make that
file available to the normal ACL migration with `SOCIACL_STATEMENT_BINDINGS_FILE`
or `--statement-bindings-file`. The owner migration prepares the floor tables
in the existing protected schemas and initializes the declared scope. Repeating
migration preserves the existing markers and all floor rows. Partial tables or
one-sided markers refuse migration. The serving role receives floor-table access
through that migration and still uses the existing statement binding.

The deployment owner can call
`acl_service.infrastructure.statement_source_setup.prepare_statement_source`
with its existing migration connection, the private binding path, the
serving role and the expected tenant. It creates the two absent schemas
in that same database and grants the serving role access to the source
tables. The migration and serving connections must use separate roles.
Admit the signed graph through the existing statement enrollment path,
then run the floor migration before mounting the binding. The floor
scope references the admitted graph and checkpoint. Repeating the
preparation and migration preserves previous floor rows.

Use the operator import below for a scope with prior floor rows.

New PostgreSQL statement sources include the floor tables. For an existing
source, its schema owner runs `install_statement_owner_chain_floors` from
`acl_service.infrastructure.postgres_media_provision` against the existing
history and checkpoint schemas before enabling the consumer. Give the serving
role SELECT on `forum_owner_chain_floor_scopes` and SELECT, INSERT and UPDATE
on `forum_owner_chain_floors` in both schemas.

Before the first floor request, initialize the scope once with
`initialize_statement_owner_chain_floors` from
`acl_service.infrastructure.forum_owner_chain_floor`. Use a PostgreSQL
statement store opened with the schema owner role. For an existing consumer,
stop writes to its old floor store and take the row count and full export in
one database snapshot. Pass the count as `expected_count` and a dictionary
keyed by principal with `minSeq`, `headSeq`, and `headId` values as
`exported_floors`. Use an empty dictionary and zero for a source with no
previous floor rows. Initialization imports the export and enables both
sides atomically, and a second initialization is refused.

Each scope retains up to 4,096 distinct principals, with up to 512 ASCII
bytes per principal. Initialization preserves larger trusted exports and
sets their initial row count as the limit. A full scope can still advance
existing floors. A batch that would exceed capacity returns 403 and commits
no changes.

Floor operations return 503 until the selected scope is initialized. Missing
tables or diverging floors after an independent restore also make floor
operations unavailable. Other statement operations continue to work while
the floor tables are installed and initialized.
