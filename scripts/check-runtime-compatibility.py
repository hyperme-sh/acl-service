"""Compare the qualified owner OCI runtime with its previously published API."""
import hashlib
import json
import re
import subprocess
import sys

from runtime_baseline import baseline, github_bytes, require, version


def equal_json(left, right):
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def compatible_openapi(old, new):
    """Conservative minor gate: only wholly new OpenAPI operations/schemas.

    Existing operations, schemas, auth, servers and all other fields must remain
    exactly equal. Unknown changes never pass by default.
    """
    if equal_json(old, new):
        return True
    if not (isinstance(old.get('openapi'), str) and old.get('openapi') == new.get('openapi')):
        return False
    # Adding paths/schemas can affect references in an invalid baseline. Reject
    # any external or unresolved local references before considering additions.
    def resolve(document, reference):
        if not isinstance(reference, str) or not reference.startswith('#/') or '%' in reference:
            raise ValueError('Unsupported reference')
        target = document
        for part in reference[2:].split('/'):
            if re.search(r'~(?:[^01]|$)', part):
                raise ValueError('Invalid JSON pointer escape')
            key = part.replace('~1', '/').replace('~0', '~')
            if isinstance(target, list):
                if not re.fullmatch(r'0|[1-9][0-9]*', key):
                    raise ValueError('Invalid array pointer')
                target = target[int(key)]
            else:
                target = target[key]
        return target

    old_references = set()
    for document in (old, new):
        def visit(node):
            if isinstance(node, dict):
                # Scope-changing and dynamic references need a semantic resolver.
                # Never treat them as ordinary document-root JSON pointers.
                if any(key in node for key in ('$id', '$anchor', '$dynamicRef', '$dynamicAnchor',
                                                '$recursiveRef', '$recursiveAnchor')):
                    return False
                if '$ref' in node:
                    try:
                        resolve(document, node['$ref'])
                    except (KeyError, TypeError, ValueError, IndexError):
                        return False
                    if document is old:
                        old_references.add(node['$ref'])
                return all(visit(v) for v in node.values())
            return not isinstance(node, list) or all(visit(v) for v in node)
        if not visit(document):
            return False
    for reference in old_references:
        try:
            if not equal_json(resolve(old, reference), resolve(new, reference)):
                return False
        except (KeyError, TypeError, ValueError, IndexError):
            return False
    # Only additive whole paths and unused new named schemas are admitted.
    # Changes to existing path objects (even new methods) require deeper review.
    def overlaps(left, right):
        a, b = left.strip('/').split('/'), right.strip('/').split('/')
        return len(a) == len(b) and all(x == y or '{' in x or '{' in y for x, y in zip(a, b))
    for path in set(new.get('paths', {})) - set(old.get('paths', {})):
        if any(overlaps(path, prior) for prior in old.get('paths', {})):
            return False
    stripped = json.loads(json.dumps(new))
    for key in set(new.get('paths', {})) - set(old.get('paths', {})):
        del stripped['paths'][key]
    old_schemas = old.get('components', {}).get('schemas', {})
    new_schemas = new.get('components', {}).get('schemas', {})
    for key in set(new_schemas) - set(old_schemas):
        del stripped['components']['schemas'][key]
    return equal_json(stripped, old)


def runtime_contract(image, repository, revision, *, include_package, run=subprocess.run):
    run(["docker", "pull", image], check=True, capture_output=True, timeout=180)
    inspect = run(["docker", "image", "inspect", "--format", "{{json .Config.Labels}}", image],
                  check=True, capture_output=True, text=True, timeout=30)
    labels = json.loads(inspect.stdout)
    source = labels.get("org.opencontainers.image.source")
    source_matches = source == f"https://github.com/{repository}"
    require(source_matches and labels.get("org.opencontainers.image.revision") == revision,
            "The OCI image does not identify the expected source revision")
    code = """
import hashlib
import importlib.metadata
import json
from pathlib import Path
import sys
from acl_service.app import app

result = {"openapi": app.openapi()}
if sys.argv[1] == "package":
    distribution = importlib.metadata.distribution("acl-service")
    result["package_version"] = distribution.version
    result["package"] = {"packaged_file_sha256": {
        str(path): hashlib.sha256(path.locate().read_bytes()).hexdigest()
        for path in distribution.files
        if path.parts[0] == "acl_service" and path.suffix != ".pyc"
    }}
    result["package"]["requires_dist"] = sorted(distribution.metadata.get_all("Requires-Dist", []))
    result["package"]["requires_python"] = distribution.metadata.get("Requires-Python")
    admission = Path("/opt/acl-admission")
    result["admission"] = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in admission.iterdir()
        if path.is_file()
    }
print(json.dumps(result))
"""
    mode = "package" if include_package else "openapi"
    exported = run(["docker", "run", "--rm", "--network", "none", "--read-only",
                    "--tmpfs", "/tmp:rw,nosuid,nodev,size=32m", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", "--entrypoint", "python",
                    image, "-I", "-B", "-c", code, mode], check=True, capture_output=True, text=True, timeout=60)
    require(len(exported.stdout) <= 4 * 1024 * 1024, "Runtime API document is oversized")
    return json.loads(exported.stdout)


def compare(previous, candidate, patch):
    for document in (previous, candidate):
        require(isinstance(document, dict) and isinstance(document.get("openapi"), str)
                and isinstance(document.get("paths"), dict) and document["paths"]
                and isinstance(document.get("info"), dict), "Complete OpenAPI export required")
        document["info"].pop("version", None)
    if patch:
        new_paths = candidate["paths"].keys() - previous["paths"].keys()
        require(all(path.startswith("/api/v1/internal/")
                    for path in new_paths), "The patch adds a public API operation")
    require(compatible_openapi(previous, candidate), "The release changes an existing OpenAPI operation or schema")


def package_contract(repository, revision, fetch=github_bytes):
    base = f"repos/{repository}/contents/releases/candidate"
    raw_header = "application/vnd.github.raw+json"
    declaration = json.loads(fetch(f"{base}/release.json?ref={revision}", raw_header))
    contract = declaration["components"]["acl-service"]
    raw = fetch(f"{base}/contract.json?ref={revision}", raw_header)
    require(contract["contract"] == "contract.json"
            and hashlib.sha256(raw).hexdigest() == contract["contract_sha256"],
            "ACL package contract differs from its tagged declaration")
    return json.loads(raw)


def verify_package_contract(declared, installed):
    fields = ('packaged_file_sha256', 'requires_dist', 'requires_python')
    require(installed == {field: declared[field] for field in fields},
            "Tagged package contract differs from the qualified runtime")


def compare_patch_contract(previous, candidate):
    require(previous == candidate, "Patch changed the accepted ACL package contract")


def compare_admission_contract(previous, candidate):
    require({"package.json", "package-lock.json", "libsociacl.so"} <= set(previous)
            and previous == candidate, "Patch changed the installed ACL admission files")


def main(repository, tag, revision, digest):
    previous = baseline(repository, tag, revision, digest)
    image = f"ghcr.io/{repository}/runtime"
    candidate_runtime = runtime_contract(f"{image}@{digest}", repository, revision,
                                         include_package=True)
    require(candidate_runtime["package_version"] == tag.removeprefix("v"),
            "Installed package version differs from the requested OCI tag")
    verify_package_contract(package_contract(repository, revision), candidate_runtime["package"])
    if previous is None:
        return

    patch = version(previous["version"])[:2] == version(tag)[:2]
    previous_runtime = runtime_contract(f"{image}@{previous['digest']}", repository,
                                        previous["revision"], include_package=patch)
    compare(previous_runtime["openapi"], candidate_runtime["openapi"], patch=patch)
    if patch:
        compare_patch_contract(previous_runtime["package"], candidate_runtime["package"])
        compare_admission_contract(previous_runtime["admission"], candidate_runtime["admission"])


if __name__ == "__main__":
    main(*sys.argv[1:])
