from pathlib import Path
import runpy
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def test_runtime_install_drops_inherited_credentials(monkeypatch):
    monkeypatch.setenv('GITHUB_TOKEN', 'test-only')
    monkeypatch.setenv('DEPENDENCY_READ_TOKEN', 'test-only')
    monkeypatch.setenv('GIT_CONFIG_VALUE_0', 'test-only')
    captured = []
    monkeypatch.setattr(subprocess, 'run', lambda *args, **kwargs: captured.append((args, kwargs)))
    runpy.run_path(str(ROOT / 'scripts/install-image-runtime.py'))
    args, kwargs = captured[0]
    assert args[0] == ['uv', 'sync', '--frozen', '--no-dev', '--no-editable', '--no-cache']
    assert kwargs['check']
    for key in ('GITHUB_TOKEN', 'DEPENDENCY_READ_TOKEN', 'GIT_CONFIG_VALUE_0'):
        assert key not in kwargs['env']
    assert kwargs['env']['GIT_CONFIG_GLOBAL'] == '/dev/null'


def test_image_checked_before_export_without_registry_access():
    workflow = (ROOT / '.github/workflows/package.yml').read_text()
    build, publish = workflow.split('  publish:\n')
    assert 'packages: write' not in build and 'id-token: write' not in build
    assert 'create-github-app-token' not in workflow
    assert build.index('scripts/check-runtime-startup.py') < build.index('docker image save')
    assert 'scripts/check-image.sh' in build
    assert 'needs.stage.outputs.artifact' in publish
    assert 'env GITHUB_ACTIONS="$GITHUB_ACTIONS" RELEASE_CANDIDATE_DIR=' in build
