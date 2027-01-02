"""Verify the archived dependency graph; never install it into new runtimes without fetching Git."""
import email.parser
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib
import zipfile


def tagged_source(requirement):
    match = re.fullmatch(r'(controlplane-[a-z-]+|operator-ban-store|auth-service|spanopticon-models|spanopticon-tests|hypermesh-ticket|user-service) @ git\+https://github.com/hyperme-sh/([a-z-]+)\.git@(v[0-9]+\.[0-9]+\.[0-9]+|[0-9a-f]{40})(#subdirectory=(?:core/user-service/contracts|core/user-service|compatibility))?', requirement)
    if not match:
        raise ValueError('Unsupported dependency tag')
    name, repo, revision, subdirectory = match.groups()
    if repo != {'operator-ban-store':'user-service','spanopticon-models':'controlplane-models','spanopticon-tests':'controlplane-tests','controlplane-legacy-auth-bridge':'controlplane-identity'}.get(name,name) or subdirectory != {'operator-ban-store':'#subdirectory=core/user-service/contracts','user-service':'#subdirectory=core/user-service','controlplane-legacy-auth-bridge':'#subdirectory=compatibility'}.get(name):
        raise ValueError('Unexpected dependency owner or subdirectory')
    query = subdirectory[1:].replace('/', '%2F') + '&' if subdirectory else ''
    return name, f'https://github.com/hyperme-sh/{repo}.git?{query}rev={revision}'


def verify(root):
    root = Path(root); directory = root/'tests_artifacts/dependencies'
    records = json.loads((directory/'manifest.json').read_text())['dependencies']
    project = tomllib.loads((directory/'pyproject.toml').read_text())
    lock = tomllib.loads((directory/'uv.lock').read_text())
    locked = {}
    for entry in lock['package']:
        if 'git' in entry['source']:
            if entry['name'] in locked: raise ValueError('Ambiguous locked dependency')
            locked[entry['name']] = entry
    if not locked or len(records) != len(locked) or {r['distribution'] for r in records} != set(locked):
        raise ValueError('Fixture inventory differs from locked dependencies')
    overrides = dict(tagged_source(requirement) for requirement in
                     project.get("tool", {}).get("uv", {}).get("override-dependencies", []))
    for name, source in overrides.items():
        if name not in locked or locked[name]["source"]["git"].partition("#")[0] != source:
            raise ValueError("Dependency override differs from locked dependency")

    def references(requirements):
        children = set()
        for requirement in requirements:
            if 'git+' not in requirement: continue
            base, separator, marker = requirement.partition(' ; ')
            if separator:
                # This lane admits base requirements only. Explicit private extras
                # are rejected by tagged_source(), so an extra-only edge is not active.
                if not re.fullmatch(r"extra == (['\"])[a-z0-9-]+\1", marker):
                    raise ValueError('Unsupported conditional dependency')
                continue
            name, source = tagged_source(base)
            if name not in locked or locked[name]['source']['git'].partition('#')[0] != overrides.get(name, source):
                raise ValueError('Declared dependency differs from locked dependency')
            children.add(name)
        return children
    roots = references(project['project']['dependencies'] + project.get('dependency-groups', {}).get('dev', []))
    graph, wheels = {}, []
    for record in records:
        name = record['distribution']; revision = record['dependency_revision']
        artifact = record['artifact_revision']
        if not re.fullmatch('[0-9a-f]{40}', artifact):
            raise ValueError('Fixture does not match dependency revision')
        source, _, commit = locked[name]['source']['git'].partition('#')
        if (commit != artifact or locked[name]['version'] != record['version']
                or (revision != artifact and source.rpartition('rev=')[2] != revision)):
            raise ValueError('Fixture does not match locked dependency')
        filename = record['wheel']
        if Path(filename).name != filename or not filename.endswith('.whl'):
            raise ValueError('Fixture must stay in its directory')
        wheel = directory/filename
        if not wheel.resolve().is_relative_to(directory.resolve()): raise ValueError('Fixture escapes directory')
        if hashlib.sha256(wheel.read_bytes()).hexdigest() != record['sha256']: raise ValueError('Fixture digest mismatch')
        with zipfile.ZipFile(wheel) as archive:
            names = archive.namelist(); metadata = [n for n in names if n.endswith('.dist-info/METADATA')]
            if len(names) != len(set(names)) or len(metadata) != 1: raise ValueError('Ambiguous wheel metadata')
            info = email.parser.BytesParser().parsebytes(archive.read(metadata[0]))
            if info.get_all('Name') != [name] or info.get_all('Version') != [record['version']]:
                raise ValueError('Fixture metadata differs from dependency')
            graph[name] = references(info.get_all('Requires-Dist', []))
        wheels.append(wheel.resolve())
    reached, pending = set(), list(roots)
    while pending:
        name = pending.pop()
        if name not in reached:
            reached.add(name); pending.extend(graph[name])
    if reached != set(locked): raise ValueError('Unreachable private dependency fixture')
    return wheels


if __name__ == '__main__':
    print('\n'.join(str(p) for p in verify(sys.argv[1])))
