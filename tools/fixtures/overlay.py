"""Render a TEST ACL Compose overlay for a resolved owner version."""

import argparse
import json
from pathlib import Path


from re import compile as compile_pattern

SEMVER = compile_pattern(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
ACL_RUNTIME = "ghcr.io/hyperme-sh/acl-service/runtime"


def render(image):
    repository, separator, tag = image.rpartition(":")
    if not separator or repository != ACL_RUNTIME or not SEMVER.fullmatch(tag):
        raise ValueError("Expected an ACL owner semver image reference")
    return {
        "services": {
            "acl-service": {
                "image": image,
                "pull_policy": "never",
                "environment": {
                    "DATABASE_URL": "${ACL_DATABASE_URL:?provision dedicated ACL runtime credentials}",
                    "PYTHONPATH": "",
                    "PATH": "/opt/venv/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin",
                },
                "healthcheck": {
                    "test": [
                        "CMD",
                        "/opt/venv/bin/python",
                        "-I",
                        "-c",
                        "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/', timeout=3).read()",
                    ],
                    "interval": "5s",
                    "timeout": "5s",
                    "retries": 12,
                    "start_period": "60s",
                },
            }
        }
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--image",
        required=True,
        help="ACL owner image selected by its stable version tag",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = render(args.image)
    # Refuse to overwrite an active configuration accidentally. JSON is valid
    # Compose input; unrelated service environment/secrets remain inherited.
    with args.output.open("x") as output:
        output.write(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
