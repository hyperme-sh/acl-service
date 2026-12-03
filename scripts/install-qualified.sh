#!/usr/bin/env bash
# Install the application against the matching source archive's frozen lock.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
if [[ $# != 2 ]]; then echo 'Usage: install-qualified.sh PYTHON APPLICATION_WHEEL' >&2; exit 2; fi
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
uv export --project "$root" --frozen --no-dev --no-emit-project --format requirements-txt --output-file "$scratch/requirements.txt" >/dev/null
uv pip install --no-config --python "$1" --no-deps -r "$scratch/requirements.txt" "$2"
