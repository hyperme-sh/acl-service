"""Independently compare an ACL wheel or installed runtime to qualified source."""
import argparse
import hashlib
from pathlib import Path
import tomllib

from export_release_contract import snapshot


def package_contract(source):
    source = Path(source)
    project = tomllib.loads((source / 'pyproject.toml').read_text())['project']
    if project['name'] != 'acl-service':
        raise ValueError('The tagged project must be acl-service')
    directory = source / 'src'
    members = {}
    for path in (directory / 'acl_service').rglob('*'):
        if path.is_symlink():
            raise ValueError('Unexpected symlink in ACL package')
        if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc':
            members[path.relative_to(directory).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    if 'acl_service/__init__.py' not in members:
        raise ValueError('Tagged ACL package is incomplete')
    return project['version'], {'packaged_file_sha256': members,
                                'requires_python': project.get('requires-python'),
                                'requires_dist': sorted(project.get('dependencies', []))}


def verify_package_contract(expected, installed):
    if expected != installed:
        raise ValueError("Tagged package differs from the qualified runtime or built wheel")


def verify(wheel, source):
    expected_version, expected = package_contract(source)
    installed, evidence = snapshot(wheel)
    if evidence['version'] != expected_version:
        raise ValueError("Wheel version differs from the tagged ACL package")
    verify_package_contract(expected, installed)
    return evidence


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('wheel', type=Path)
    parser.add_argument('source', type=Path)
    args = parser.parse_args()
    print(verify(args.wheel, args.source)['wheel_sha256'])
