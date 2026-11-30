"""Read the owner runtime baseline from immutable stable GitHub releases."""
import hashlib
import json
import os
import re
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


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


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def github_bytes(path, accept, limit):
    request = Request(
        f"https://api.github.com/{path}",
        headers={"Accept": accept, "User-Agent": "owner-runtime-admission"},
    )
    request.add_unredirected_header("Authorization", f"Bearer {os.environ['GH_TOKEN']}")
    try:
        response = build_opener(NoRedirect()).open(request, timeout=40)
    except HTTPError as error:
        if error.code != 302 or accept != "application/octet-stream":
            raise
        with error:
            location = error.headers["Location"]
            target = urlsplit(location)
            require(target.scheme == "https" and target.hostname in {
                "release-assets.githubusercontent.com", "objects.githubusercontent.com",
            }, "Unexpected release asset redirect")
        response = build_opener(NoRedirect()).open(location, timeout=40)
    with response:
        raw = response.read(limit + 1)
    require(len(raw) <= limit, "GitHub response is oversized")
    return raw


def github(path):
    return json.loads(github_bytes(path, "application/vnd.github+json", 16 * 1024 * 1024))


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
    asset_id = asset["id"]
    require(type(asset_id) is int and asset_id > 0, "Missing stable release asset ID")
    raw = github_bytes(f"repos/{repository}/releases/assets/{asset_id}", "application/octet-stream", 65536)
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
    require(repository == "hyperme-sh/acl-service", "Unexpected owner repository")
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
