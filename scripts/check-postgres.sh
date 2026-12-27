#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true ]] || { echo 'PostgreSQL qualification runs only in CI' >&2; exit 1; }
cd "$(dirname "$0")/.."
unset PYTHONPATH UV_NO_SYNC
uv sync --frozen --no-editable  # NOSONAR: builds this checkout; every dependency comes from uv.lock
if [[ -n "${RELEASE_CANDIDATE_DIR:-}" ]]; then
  uv pip install --python "${UV_PROJECT_ENVIRONMENT:-$PWD/.venv}/bin/python" --no-deps --reinstall "$RELEASE_CANDIDATE_DIR"/*.whl
fi
# Isolated Python must import the installed distribution, never checkout source.
uv run --no-sync python -I -c 'import acl_service; assert "/site-packages/" in acl_service.__file__, acl_service.__file__'
uv run --no-sync python -I -m pytest integration -v
