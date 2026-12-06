"""Inspect every retained layer without executing it."""
import argparse
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile
import tempfile


def workspace_path(value):
    workspace = Path.cwd()
    path = Path(value)
    if not path.name or '..' in path.parts:
        raise ValueError('Inspection paths must stay inside the working directory')
    parent = (workspace / path).parent.resolve(strict=True)
    if not parent.is_relative_to(workspace):
        raise ValueError('Inspection paths must stay inside the working directory')
    return parent / path.name

def unpack_image(archive, destination, *, enforce_user=True):
    archive = workspace_path(archive)
    destination = workspace_path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError('Inspection output directory already exists')
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError('Image archive must be a regular file')
        with tempfile.TemporaryDirectory(dir=destination.parent, prefix='.image-inspection-') as temporary:
            staging = Path(temporary) / 'layers'
            staging.mkdir(mode=0o700)
            result = _inspect(source, staging, enforce_user)
            staging.rename(destination)
            return result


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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', help='Saved image archive inside the working directory')
    parser.add_argument('destination', help='New directory inside the working directory')
    args = parser.parse_args()
    print(json.dumps(unpack_image(args.archive, args.destination)))
