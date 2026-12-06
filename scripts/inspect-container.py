"""Inspect every retained layer without executing it."""
import argparse
from contextlib import contextmanager, suppress
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile
import uuid


DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def require_private_directory(directory):
    info = os.fstat(directory)
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError('Inspection directories must be owned and writable only by the operator')


@contextmanager
def inspection_parent(workspace, workspace_fd, value):
    path = Path(value)
    if path.is_absolute():
        try:
            path = path.relative_to(workspace)
        except ValueError:
            raise ValueError('Inspection paths must stay inside the working directory') from None
    if not path.name or '..' in path.parts:
        raise ValueError('Inspection paths must stay inside the working directory')
    directory = os.dup(workspace_fd)
    try:
        for part in path.parts[:-1]:
            component = os.path.basename(part)
            try:
                child = os.open(component, DIRECTORY_FLAGS, dir_fd=directory)
            except OSError as error:
                raise ValueError('Inspection paths must use real directories inside the working directory') from error
            os.close(directory)
            directory = child
            require_private_directory(directory)
        yield directory, path.name
    finally:
        os.close(directory)


def require_new_destination(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise ValueError('Inspection output directory already exists')


def unpack_image(archive, destination, *, enforce_user=True):
    workspace = Path.cwd()
    workspace_fd = os.open('.', DIRECTORY_FLAGS)
    try:
        require_private_directory(workspace_fd)
        with (
            inspection_parent(workspace, workspace_fd, archive) as (archive_dir, archive_name),
            inspection_parent(workspace, workspace_fd, destination) as (output_dir, output_name),
        ):
            require_new_destination(output_dir, output_name)
            fd = os.open(archive_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=archive_dir)
            with os.fdopen(fd, 'rb') as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    raise ValueError('Image archive must be a regular file')
                return stage_inspection(source, workspace_fd, output_dir, output_name, enforce_user)
    finally:
        os.close(workspace_fd)


def stage_inspection(source, workspace_fd, output_dir, output_name, enforce_user):
    # Stage relative to the private working directory held by this process.
    staging = f'.image-inspection-{uuid.uuid4().hex}'
    os.mkdir(staging, mode=0o700, dir_fd=workspace_fd)
    try:
        result = _inspect(source, Path(staging), enforce_user)
        require_new_destination(output_dir, output_name)
        os.rename(staging, output_name, src_dir_fd=workspace_fd, dst_dir_fd=output_dir)
        return result
    except BaseException:
        with suppress(FileNotFoundError):
            shutil.rmtree(staging, dir_fd=workspace_fd)
        raise


def _inspect(archive, destination, enforce_user):
    # Inspect every final-image layer, including deleted lower-layer files.
    with tarfile.open(fileobj=archive, mode='r:*') as outer:
        manifest=json.load(outer.extractfile('manifest.json'))
        if len(manifest)!=1:raise ValueError('Expected one saved image')
        config=json.load(outer.extractfile(manifest[0]['Config']))
        if enforce_user and config.get('config',{}).get('User')!='65532:65532':raise ValueError('Runtime must be unprivileged')
        configured_names = []
        for variable in config.get('config', {}).get('Env', []):
            key = variable.partition('=')[0]
            if key.startswith(('HYPERMESH_', 'CONDUCTOR_')):
                configured_names.append(key)
                if enforce_user:
                    raise ValueError('Image must not inherit routing or credential configuration')
        for i,name in enumerate(manifest[0]['Layers']):
            target=destination/str(i);target.mkdir()
            with tarfile.open(fileobj=outer.extractfile(name)) as layer:
                members=[]
                for member in layer:
                    path=PurePosixPath(member.name)
                    if path.is_absolute() or '..' in path.parts:raise ValueError('Unsafe layer path')
                    # No links/devices are materialized; scan regular bytes in every layer.
                    if member.isfile() or member.isdir():members.append(member)
                layer.extractall(target,members=members,filter='data')
        (destination/"image-config.json").write_text(json.dumps(config,indent=2))
        return {"layers":len(manifest[0]["Layers"]),"user":config.get("config",{}).get("User", ""), "configured_environment_names": sorted(set(configured_names))}

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, epilog='Run inside an operator-owned working directory.')
    parser.add_argument('archive', help='Saved image archive inside the working directory')
    parser.add_argument('destination', help='New directory on the same filesystem inside the working directory')
    args = parser.parse_args()
    print(json.dumps(unpack_image(args.archive, args.destination)))
