#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
image=${1:?Pass the locally built image tag or digest}
# Verify legal text survives into the shipped runtime, without network access.
docker run --rm --network none --read-only "$image" python -I -c '
import hashlib,json
from pathlib import Path
root=Path("/usr/share/acl-service")
assert (root/"LICENSE").is_file() and (root/"NOTICE").is_file()
rows=json.loads((root/"notices/python/index.json").read_text())
assert rows
for row in rows:
    import re
    key=re.sub(r"[-_.]+", "-", row["name"]).lower()
    for item in row["texts"].values():
        assert hashlib.sha256((root/"notices/python"/key/item["file"]).read_bytes()).hexdigest()==item["sha256"]
node=json.loads((root/"notices/node/source.json").read_text())
assert hashlib.sha256((root/"notices/node/LICENSE").read_bytes()).hexdigest()==node["sha256"]
assert list((root/"notices/native/owner").rglob("LICENSE*"))
npm=Path("/opt/acl-admission")
packages=json.loads((npm/"npm-notices.json").read_text())
assert packages
for row in packages:
    for item in row["texts"]:
        assert hashlib.sha256((npm/"node_modules"/item["path"]).read_bytes()).hexdigest()==item["sha256"]
print("Verified installed Python, npm, Node and native legal texts")
'
# Compare installed runtime bytes to the maintained package, not a historical tree.
python3 - "$image" <<'PY'
import hashlib, json, pathlib, subprocess, sys
root = pathlib.Path('src/acl_service')
expected = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
code = '''import hashlib,json,pathlib,acl_service
root=pathlib.Path(acl_service.__file__).parent
assert str(root).startswith('/opt/venv/'), str(root)
print(json.dumps({str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest()
 for p in root.rglob('*') if p.is_file() and '__pycache__' not in p.parts}))'''
actual = json.loads(subprocess.check_output(['docker', 'run', '--rm', '--network', 'none',
                    sys.argv[1], 'python', '-I', '-c', code], text=True))
assert actual == expected, 'Image runtime differs from maintained package'
print('Image imports the exact maintained package bytes')
PY
docker run --rm --network none --read-only --tmpfs /tmp \
  --mount "type=bind,src=$PWD/tests/container_http.py,dst=/checks/container_http.py,readonly" \
  "$image" python -I /checks/container_http.py

# Exercise the image-owned writer offline, with only public test vectors on stdin.
python3 - <<'PY' | docker run --rm -i --read-only --network none --tmpfs /tmp "$image" python -I -c '
import json, sys
from pathlib import Path
sys.path.insert(0, "/opt/acl-admission")
from history_admission import EnrollmentGrant, HistoryAdmission
from acl_service.infrastructure.sqlite_history_store import SqliteHistoryStore
f, operations = json.load(sys.stdin)
p = f["genesis"]
grant = EnrollmentGrant(p, "qualification", "one-use-grant", f["now"] + 60)
writer = HistoryAdmission(SqliteHistoryStore(Path("/tmp/history.sqlite")), grant_for=lambda _: grant,
                          trust_at=lambda _: {k: f[k] for k in ("policy","jwks","pinnedIss")}, clock=lambda: f["now"])
writer.enroll(p, json.dumps(f["binding"]).encode(), f["signature"])
assert writer.apply_store_operation(p, "recovery", operations["current"]) == 1
assert writer.apply_store_operation(p, "wraps", operations["wrap"]) == 1
# Check the fixed image bundle can be loaded by the default-off startup adapter.
# Provisioning below is confined to this disposable CI container/public fixture.
import hashlib
from acl_service.infrastructure.initialize_ciphertext_freshness import initialize
from acl_service.infrastructure.statement_bindings import BindingSettings, _source
from uuid import UUID
history = Path("/tmp/history.sqlite")
freshness = Path("/tmp/freshness.sqlite")
initialize(history, hashlib.sha256(history.read_bytes()).hexdigest(), freshness)
source = _source(BindingSettings(UUID("a5ed86d0-cb50-4404-a5ac-410aab086a82"),
                                "ci-service", "ci", history, freshness))
assert source.production_ready
assert source.store.require_authority_checkpoint
assert source.tenant == "a5ed86d0-cb50-4404-a5ac-410aab086a82"
delegation = _source(BindingSettings(UUID("a5ed86d0-cb50-4404-a5ac-410aab086a82"),
                                    "ci-service", "ci-agents", history, freshness), delegations=True)
assert delegation.production_ready
assert type(delegation).__name__ == "DelegationSource"
'
import json
from pathlib import Path
print(json.dumps([json.loads(path.read_bytes()) for path in
                  (Path("admission/fixture.json"), Path("admission/store-fixture.json"))]))
PY

# Read-only legal inventory and import/replacement contracts stay in CI.
docker run --rm --network none --read-only "$image" cat /usr/share/acl-service/notices/runtime-review.json
bash scripts/check-library-replacement.sh "$image"
bash scripts/check-no-source-bundles.sh "$image"

# Exercise the staged entry point with the shipped admission bundle and
# private file modes. The fixture has no network or database access.
docker run --rm --network none --read-only --tmpfs /tmp "$image" python -I -c '
import json, os, secrets
from pathlib import Path
from uuid import uuid4
from acl_service.plane_startup import create_app, ISSUER_SUBJECT, TEST_ISSUER, TEST_TENANT
os.umask(0o077)
bindings = Path("/tmp/issuer-bindings")
bindings.write_text(json.dumps({"version": 1, "bindings": [
    dict(tenant=TEST_TENANT, subject=ISSUER_SUBJECT, issuerSource=str(uuid4()), policyFile="/tmp/policy")
]}))
os.environ.update(KEYCLOAK_ISSUER=TEST_ISSUER, S3RCH_ACL_ENROLLMENT_ISSUER=TEST_ISSUER,
    S3RCH_SPANOPTICON_TENANT_ID=TEST_TENANT, S3RCH_ACL_ISSUER_SUBJECT=ISSUER_SUBJECT,
    S3RCH_TEST_SQUAD_CREATION="true", SOCIACL_CREDENTIAL_BINDINGS_FILE=str(bindings),
    PLANE_ACL_CREDENTIAL_ORIGIN="https://plane.invalid", PLANE_ACL_CREDENTIAL_TOKEN=secrets.token_hex(32))
from fastapi.testclient import TestClient
with TestClient(create_app()) as client:
    assert client.post("/internal/issuer/credential", json={}).status_code == 403
    assert client.post("/api/v1/acl/sociacl/contacts/read", json={}).status_code == 503
print("Verified staged ACL issuer startup without a database")
'
