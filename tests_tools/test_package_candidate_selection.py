from pathlib import Path


def test_preparation_verifies_both_wheels_against_independent_source():
    script = (Path(__file__).resolve().parents[1] / 'scripts/check-package.sh').read_text()
    for directory in ('dist', 'rebuilt'):
        assert f'python3 scripts/verify_release_candidate.py "$scratch"/{directory}/*.whl' in script
    assert 'cmp "$scratch"/dist/*.whl "$scratch"/rebuilt/*.whl' in script


def test_azure_identity_is_isolated_from_repository_code():
    workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/publish-azure-runtime.yml").read_text()
    assert 'ACR_NAME: ${{ vars.ACR_NAME }}' in workflow
    assert ': "${ACR_NAME:?}"' in workflow
    assert "id-token: write" in workflow
    assert "actions/checkout@" not in workflow and "scripts/" not in workflow
    assert "repos/$GITHUB_REPOSITORY/commits/refs/tags/$VERSION_TAG" in workflow
    assert "org.opencontainers.image.revision" in workflow
    assert "org.opencontainers.image.source" in workflow
    assert "steps.release.outputs.digest" in workflow
    assert workflow.index("org.opencontainers.image.source") < workflow.index("azure/login@")
