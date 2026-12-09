"""Compare the qualified owner OCI runtime with its previously published API."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from runtime_baseline import require, version
from verify_release_candidate import package_contract, verify_package_contract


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
    exported = run(["docker", "run", "--pull=never", "--rm", "--network", "none", "--read-only",
                    "--tmpfs", "/tmp:rw,nosuid,nodev,size=32m", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", "--entrypoint", "python",
                    image, "-I", "-B", "-c", code, mode], check=True, capture_output=True, text=True, timeout=60)
    require(len(exported.stdout) <= 4 * 1024 * 1024, "Runtime API document is oversized")
    return json.loads(exported.stdout)


# Exact published baseline and reviewed network-history release. Inventory hashes
# cover the complete package (including dependencies) and every admission file.
RECOVERY_RELEASE = (
    "v0.1.1", "2b5b91cae06a0c13f5ca3519e009591961211e53",
    "v0.1.3", "5139dccc14076d26a403812e1532249d60ef6b8c",
)
RECOVERY_OPERATIONS = {
    "/api/v1/acl/networks/{principal}/founder": {"get"},
    "/api/v1/acl/networks/{principal}/recovery": {"get"},
    "/api/v1/acl/networks/{principal}/genesis": {"put"},
    "/api/v1/acl/networks/{principal}/records": {"post"},
}
RECOVERY_INVENTORIES = {
    "package": ("d05f05ab81138c54cb33982432851d18d8135cfd8067010d9e8fd118dfedb028",
                "a883623f1d691a7b69a4b9449aa9e79e0e88e1249bda00a715261af7268d7414"),
    "admission": ("fa359ff5371c352fc7ff176a3604945727a3c705ad7ddd7cbf0f70a69f2485d4",
                  "4af7d7443d20deb2bb4318ff1611072c3a0878b4657310c15f4acda37ddedb9c"),
}


def inventory_hash(value):
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def compare(previous, candidate, patch, *, recovery=False):
    for document in (previous, candidate):
        require(isinstance(document, dict) and isinstance(document.get("openapi"), str)
                and isinstance(document.get("paths"), dict) and document["paths"]
                and isinstance(document.get("info"), dict), "Complete OpenAPI export required")
        document["info"].pop("version", None)
    if patch:
        new_paths = candidate["paths"].keys() - previous["paths"].keys()
        public = {path: set(candidate["paths"][path]) for path in new_paths
                  if not path.startswith("/api/v1/internal/")}
        require(public == (RECOVERY_OPERATIONS if recovery else {}),
                "The patch adds a public API operation")
    require(compatible_openapi(previous, candidate), "The release changes an existing OpenAPI operation or schema")


def compare_patch_contract(previous, candidate):
    require(previous == candidate, "Patch changed the accepted ACL package contract")


def compare_admission_contract(previous, candidate):
    require({"package.json", "package-lock.json", "libsociacl.so"} <= set(previous)
            and previous == candidate, "Patch changed the installed ACL admission files")


def main(repository, tag, revision, image, previous_tag, previous_revision, previous_image):
    candidate_runtime = runtime_contract(image, repository, revision, include_package=True)
    require(candidate_runtime["package_version"] == tag.removeprefix("v"),
            "Installed package version differs from the requested OCI tag")
    tagged_version, declared_package = package_contract(Path(__file__).resolve().parents[1] / "tagged-source")
    require(tagged_version == candidate_runtime["package_version"], "Tagged and installed package versions differ")
    verify_package_contract(declared_package, candidate_runtime["package"])
    if not previous_tag:
        return

    patch = version(previous_tag)[:2] == version(tag)[:2]
    previous_runtime = runtime_contract(previous_image, repository, previous_revision,
                                        include_package=patch)
    recovery = (previous_tag, previous_revision, tag, revision) == RECOVERY_RELEASE
    compare(previous_runtime["openapi"], candidate_runtime["openapi"], patch=patch, recovery=recovery)
    if recovery:
        for component, expected in RECOVERY_INVENTORIES.items():
            observed = (inventory_hash(previous_runtime[component]), inventory_hash(candidate_runtime[component]))
            require(observed == expected, f"Unexpected {component} inventory in the recovery release")
    elif patch:
        compare_patch_contract(previous_runtime["package"], candidate_runtime["package"])
        compare_admission_contract(previous_runtime["admission"], candidate_runtime["admission"])


if __name__ == "__main__":
    main(*sys.argv[1:])
