import importlib.util
import io
import json
from pathlib import Path
import stat
import tarfile

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'inspect-container.py'
SPEC = importlib.util.spec_from_file_location('inspect_container', SCRIPT)
inspect_container = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inspect_container)


def write_tar(output, files):
    with tarfile.open(fileobj=output, mode='w') as archive:
        for name, content in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))


@pytest.fixture
def saved_image(tmp_path, monkeypatch):
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    layer = io.BytesIO()
    write_tar(layer, {'app/data.txt': b'tested file'})
    image = workspace / 'image.tar'
    with image.open('wb') as output:
        write_tar(output, {
            'manifest.json': json.dumps([{'Config': 'config.json', 'Layers': ['layer.tar']}]).encode(),
            'config.json': b'{"config":{"User":"65532:65532"}}',
            'layer.tar': layer.getvalue(),
        })
    return image


def test_writes_layers_to_a_new_private_directory(saved_image):
    destination = saved_image.parent / 'inspection'
    result = inspect_container.unpack_image(saved_image, destination)
    assert result['layers'] == 1
    assert stat.S_IMODE(destination.stat().st_mode) == 0o700
    assert (destination / '0/app/data.txt').read_bytes() == b'tested file'
    with pytest.raises(ValueError, match='already exists'):
        inspect_container.unpack_image(saved_image, destination)


@pytest.mark.parametrize('field', ['archive', 'destination'])
def test_refuses_a_path_through_an_outside_parent(saved_image, tmp_path, field):
    outside = tmp_path / 'outside'
    outside.mkdir()
    (saved_image.parent / 'link').symlink_to(outside, target_is_directory=True)
    inputs = {'archive': saved_image, 'destination': 'inspection'}
    inputs[field] = 'link/other'
    with pytest.raises(ValueError, match='inside the working directory'):
        inspect_container.unpack_image(**inputs)
    assert not list(outside.iterdir())


def test_failed_inspection_leaves_no_staged_output(saved_image):
    saved_image.write_bytes(b'invalid image archive')
    with pytest.raises(tarfile.ReadError):
        inspect_container.unpack_image(saved_image, 'inspection')
    assert set(saved_image.parent.iterdir()) == {saved_image}


def test_refuses_linked_parent_even_inside_workspace(saved_image):
    workspace = saved_image.parent
    directory = workspace / 'real'
    directory.mkdir()
    (workspace / 'linked').symlink_to(directory, target_is_directory=True)
    with pytest.raises(ValueError, match='real directories'):
        inspect_container.unpack_image(saved_image, 'linked/inspection')
    assert not list(directory.iterdir())


def test_refuses_group_writable_parent(saved_image):
    parent = saved_image.parent / 'shared'
    parent.mkdir()
    parent.chmod(0o770)
    with pytest.raises(ValueError, match='writable only by the operator'):
        inspect_container.unpack_image(saved_image, 'shared/inspection')
    assert not list(parent.iterdir())


def test_publishes_to_a_real_nested_directory(saved_image):
    target = saved_image.parent / 'target'
    target.mkdir()
    inspect_container.unpack_image(saved_image, 'target/inspection')
    assert (target / 'inspection/0/app/data.txt').read_bytes() == b'tested file'
