"""Select and bind the owner runtime baseline from published stable OCI tags."""
import json
import os
import re
import sys
from urllib.parse import quote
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


def github_bytes(path, accept="application/vnd.github+json"):
    request = Request(
        f"https://api.github.com/{path}",
        headers={"Accept": accept, "User-Agent": "owner-runtime-admission"},
    )
    request.add_unredirected_header("Authorization", f"Bearer {os.environ['GH_TOKEN']}")
    limit = 16 * 1024 * 1024
    with build_opener(NoRedirect()).open(request, timeout=40) as response:
        raw = response.read(limit + 1)
    require(len(raw) <= limit, "GitHub response is oversized")
    return raw


def github(path):
    return json.loads(github_bytes(path))


def stable_images(repository, fetch=github):
    owner, name = repository.split("/", 1)
    package = quote(f"{name}/runtime", safe="")
    images = {}
    for page in range(1, 101):
        batch = fetch(f"orgs/{owner}/packages/container/{package}/versions?per_page=100&page={page}")
        require(isinstance(batch, list) and len(batch) <= 100, "Incomplete OCI version inventory")
        for record in batch:
            digest = record["name"]
            require(DIGEST.fullmatch(digest), "Invalid OCI manifest digest")
            tags = record["metadata"]["container"]["tags"]
            require(isinstance(tags, list), "Incomplete OCI version tags")
            for tag in tags:
                if TAG.fullmatch(tag):
                    require(images.get(tag, digest) == digest, f"Ambiguous stable OCI tag: {tag}")
                    images[tag] = digest
        if len(batch) < 100:
            return images
    raise ValueError("OCI version inventory exceeds the verification limit")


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


def baseline(repository, tag, revision, digest):
    require(repository == "hyperme-sh/acl-service", "Unexpected owner repository")
    require(TAG.fullmatch(tag) and SHA.fullmatch(revision) and DIGEST.fullmatch(digest),
            "Exact tag, source, and OCI digest required")
    images = stable_images(repository)
    require(images.get(tag, digest) == digest, "Published stable version differs from the qualified image")
    previous = prior_release([{"tag_name": name} for name in images], tag)
    if previous is None:
        return None
    prior_tag = previous["tag_name"]
    prior_revision = github(f"repos/{repository}/commits/{prior_tag}")["sha"]
    require(SHA.fullmatch(prior_revision), "Missing stable tag revision")
    return {"version": prior_tag, "revision": prior_revision, "digest": images[prior_tag]}


if __name__ == "__main__":
    print(json.dumps(baseline(*sys.argv[1:])))
