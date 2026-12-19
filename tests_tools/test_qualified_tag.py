"""Version-based retries and first publication from the owner's CI receipts."""
import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64


@pytest.mark.parametrize("published", [True, False])
def test_selects_stable_or_replayed_image_without_reading_logs(tmp_path, published):
    # The retry must work even if every earlier Actions run has expired.
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "runtime_baseline.py").write_text(
        "import os\ndef stable_images(repo):\n    return {'v1.0.1': os.environ['PUBLISHED']}\n"
    )
    gh = tmp_path / "gh"
    gh.write_text("""#!/usr/bin/env python3
import json, os, sys
arguments = " ".join(sys.argv[1:])
sha = os.environ["SHA"]
owner = os.environ["GITHUB_REPOSITORY"]
if "/commits/refs/tags/v1.0.1" in arguments:
    print(sha)
elif "/contents/pyproject.toml?ref=" + sha in arguments:
    print('[project]\\nversion="1.0.1"')
elif os.environ["PUBLISHED"]:
    sys.exit("Stable retries must use the existing version even after CI retention expires")
elif "--help" in arguments:
    print("--allow-escape-sequences")
elif "workflows/package.yml/runs" in arguments:
    print(json.dumps([{"workflow_runs": [{"id": 32, "head_sha": sha, "event": "push",
        "head_branch": "main", "path": ".github/workflows/package.yml",
        "head_repository": {"full_name": owner}, "repository": {"full_name": owner}}]}]))
elif "/runs/32/jobs?" in arguments:
    print(json.dumps({"jobs": [
        {"id": 37, "run_attempt": 2, "conclusion": "success", "name": "stage",
         "steps": [{"name": "Stage only this run's image in GHCR", "conclusion": "success"}]},
        {"id": 38, "run_attempt": 2, "conclusion": "success", "name": "runtime-replay"},
    ]}))
elif "/runs/32/attempts/2" in arguments:
    print("success")
elif "/actions/jobs/37/logs" in arguments:
    tag = "sha-" + sha + "-32-2:"
    print(f"layer {tag} digest: {os.environ['DIGEST']} size: 1")
else:
    sys.exit("Unexpected request: " + arguments)
""")
    gh.chmod(0o755)
    selected = subprocess.check_output(
        ["bash", str(ROOT / "scripts/qualified-tag.sh"), "v1.0.1"], cwd=tmp_path, text=True,
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}",
             "GITHUB_REPOSITORY": "hyperme-sh/acl-service", "SHA": SHA, "DIGEST": DIGEST,
             "PUBLISHED": DIGEST if published else ""},
    )
    tag = "v1.0.1" if published else f"sha-{SHA}-32-2"
    assert selected.split() == [SHA, tag, DIGEST]


def test_replay_only_retry_keeps_stage_attempt_for_immutable_tag(tmp_path):
    """Stage can succeed in attempt 1 while runtime-replay succeeds only in attempt 2."""
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "runtime_baseline.py").write_text("def stable_images(repo):\n    return {}\n")
    gh = tmp_path / "gh"
    gh.write_text("""#!/usr/bin/env python3
import json, os, sys
arguments = " ".join(sys.argv[1:])
sha = os.environ["SHA"]
owner = os.environ["GITHUB_REPOSITORY"]
if "/commits/refs/tags/v1.0.1" in arguments:
    print(sha)
elif "/contents/pyproject.toml?ref=" + sha in arguments:
    print('[project]\\nversion="1.0.1"')
elif "--help" in arguments:
    print("--allow-escape-sequences")
elif "workflows/package.yml/runs" in arguments:
    print(json.dumps([{"workflow_runs": [{"id": 32, "head_sha": sha, "event": "push",
        "head_branch": "main", "path": ".github/workflows/package.yml",
        "head_repository": {"full_name": owner}, "repository": {"full_name": owner}}]}]))
elif "/runs/32/jobs?" in arguments:
    print(json.dumps({"jobs": [
        {"id": 37, "run_attempt": 1, "conclusion": "success", "name": "stage",
         "steps": [{"name": "Stage only this run's image in GHCR", "conclusion": "success"}]},
        {"id": 38, "run_attempt": 2, "conclusion": "success", "name": "runtime-replay"},
    ]}))
elif "/runs/32/attempts/1" in arguments:
    print("failure")
elif "/runs/32/attempts/2" in arguments:
    print("success")
elif "/actions/jobs/37/logs" in arguments:
    tag = "sha-" + sha + "-32-1:"
    print(f"layer {tag} digest: {os.environ['DIGEST']} size: 1")
else:
    sys.exit("Unexpected request: " + arguments)
""")
    gh.chmod(0o755)
    selected = subprocess.check_output(
        ["bash", str(ROOT / "scripts/qualified-tag.sh"), "v1.0.1"], cwd=tmp_path, text=True,
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}",
             "GITHUB_REPOSITORY": "hyperme-sh/acl-service", "SHA": SHA, "DIGEST": DIGEST},
    )
    assert selected.split() == [SHA, f"sha-{SHA}-32-1", DIGEST]
