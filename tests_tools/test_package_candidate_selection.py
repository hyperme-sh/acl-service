from pathlib import Path


def test_preparation_verifies_both_wheels_against_independent_source():
    script = (Path(__file__).resolve().parents[1] / 'scripts/check-package.sh').read_text()
    for directory in ('dist', 'rebuilt'):
        assert f'python3 scripts/verify_release_candidate.py "$scratch"/{directory}/*.whl' in script
    assert 'cmp "$scratch"/dist/*.whl "$scratch"/rebuilt/*.whl' in script


def test_azure_identity_is_isolated_from_repository_code():
    workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/publish-azure-runtime.yml").read_text()
    qualify, publish = workflow.split("  publish:\n")
    assert "actions/checkout@" in qualify and "id-token: write" not in qualify
    assert "needs: qualify" in publish and "id-token: write" in publish
    assert "needs.qualify.outputs.digest" in publish
    assert "actions/checkout@" not in publish and "bash scripts/" not in publish
