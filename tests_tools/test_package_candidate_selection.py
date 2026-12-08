from pathlib import Path


def test_preparation_verifies_both_wheels_against_independent_source():
    script = (Path(__file__).resolve().parents[1] / 'scripts/check-package.sh').read_text()
    for directory in ('dist', 'rebuilt'):
        assert f'python3 scripts/verify_release_candidate.py "$scratch"/{directory}/*.whl "$PWD"' in script
    assert 'cmp "$scratch"/dist/*.whl "$scratch"/rebuilt/*.whl' in script
