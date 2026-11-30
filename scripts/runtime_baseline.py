"""Read the owner runtime baseline from immutable stable GitHub releases."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
SHA = re.compile(r"[a-f0-9]{40}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def version(tag):
    match = TAG.fullmatch(tag)
    require(match, f"Invalid stable version tag: {tag}")
    return tuple(map(int, match.groups()))


def github(path):
    return json.loads(subprocess.check_output(["gh", "api", path], timeout=40))


def stable_releases(repository, fetch=github):
    releases = []
    for page in range(1, 101):
        batch = fetch(f"repos/{repository}/releases?per_page=100&page={page}")
        require(isinstance(batch, list) and len(batch) <= 100, "Incomplete release inventory")
        for release in batch:
            if release["prerelease"] is False and release["draft"] is False:
                version(release["tag_name"])
                releases.append(release)
        if len(batch) < 100:
            return releases
    raise ValueError("Release inventory exceeds the verification limit")


def prior_release(releases, target):
    wanted = version(target)
    latest = max(releases, key=lambda release: version(release["tag_name"]), default=None)
    if latest is None:
        return None
    require(version(latest["tag_name"]) <= wanted, "Version is older than the most recent stable release")
    previous = [release for release in releases if version(release["tag_name"]) < wanted]
    baseline = max(previous, key=lambda release: version(release["tag_name"]), default=None)
    if baseline is not None and version(baseline["tag_name"])[0] == wanted[0]:
        return baseline
    return None


def runtime_metadata(repository, release):
    tag = release["tag_name"]
    require(release.get("immutable") is True, f"{tag}: stable release must be immutable")
    asset, = (asset for asset in release["assets"] if asset["name"] == "runtime.json")
    revision = github(f"repos/{repository}/commits/{tag}")["sha"]
    require(SHA.fullmatch(revision), "Missing stable tag revision")
    with tempfile.TemporaryDirectory(prefix="owner-runtime-baseline-") as directory:
        subprocess.run(["gh", "release", "download", tag, "--repo", repository,
                        "--pattern", "runtime.json", "--dir", directory], check=True, timeout=60)
        path = Path(directory) / "runtime.json"
        require(path.stat().st_size <= 65536, "Stable runtime metadata is oversized")
        raw = path.read_bytes()
    require("sha256:" + hashlib.sha256(raw).hexdigest() == asset.get("digest"),
            "Stable runtime metadata differs from the immutable release asset")
    image = f"ghcr.io/{repository}/runtime"
    doc = json.loads(raw)
    require(type(doc.get("schema_version")) is int and doc["schema_version"] == 1
            and doc.get("version") == tag and doc.get("repository") == image and doc.get("revision") == revision
            and isinstance(doc.get("digest"), str) and DIGEST.fullmatch(doc["digest"]),
            "Stable runtime metadata does not bind the prior source and OCI image")
    return doc


def baseline(repository, tag, revision, digest):
    require(TAG.fullmatch(tag) and SHA.fullmatch(revision) and DIGEST.fullmatch(digest),
            "Exact tag, source, and OCI digest required")
    releases = stable_releases(repository)
    previous = prior_release(releases, tag)
    current = next((release for release in releases if release["tag_name"] == tag), None)
    if current is not None:
        metadata = runtime_metadata(repository, current)
        require(metadata["revision"] == revision and metadata["digest"] == digest,
                "Published stable version differs from the qualified image")
    return runtime_metadata(repository, previous) if previous is not None else None


if __name__ == "__main__":
    print(json.dumps(baseline(*sys.argv[1:])))
