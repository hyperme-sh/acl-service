#!/usr/bin/env bash
# Print the CI-qualified image tag and digest for this exact stable Git tag.
set -euo pipefail
VERSION=${1:?stable Git tag required}
[[ "$VERSION" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
tag_sha=$(gh api "repos/$GITHUB_REPOSITORY/commits/refs/tags/$VERSION" --jq .sha)
[[ "$tag_sha" =~ ^[a-f0-9]{40}$ ]]
gh api -H 'Accept: application/vnd.github.raw+json' \
  "repos/$GITHUB_REPOSITORY/contents/pyproject.toml?ref=$tag_sha" |
  python3 -c 'import sys, tomllib
if tomllib.load(sys.stdin.buffer)["project"]["version"] != sys.argv[1]:
    sys.exit("Stable tag differs from the ACL package version")' "${VERSION#v}"
# Existing releases remain reproducible even after Actions logs expire.
published=$(PYTHONPATH=scripts python3 -c 'import os, sys
from runtime_baseline import stable_images
print(stable_images(os.environ["GITHUB_REPOSITORY"]).get(sys.argv[1], ""))' "$VERSION")
if [[ -n "$published" ]]; then
  [[ "$published" =~ ^sha256:[a-f0-9]{64}$ ]]
  printf '%s %s %s\n' "$tag_sha" "$VERSION" "$published"
  exit 0
fi
log_options=()
if gh api --help | grep -F -- --allow-escape-sequences >/dev/null; then
  log_options+=(--allow-escape-sequences)
fi
runs=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/package.yml/runs" \
  -f event=push -f branch=main -f head_sha="$tag_sha" --paginate --slurp |
  jq -r --arg sha "$tag_sha" --arg repo "$GITHUB_REPOSITORY" '
    [.[].workflow_runs[] | select(.head_sha == $sha and .event == "push" and .head_branch == "main" and
      .path == ".github/workflows/package.yml" and .head_repository.full_name == $repo and .repository.full_name == $repo)]
    | sort_by(.id) | reverse | .[].id')
for QUALIFICATION_RUN in $runs; do
  producers=$(gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$QUALIFICATION_RUN/jobs?filter=all&per_page=100" |
    jq -rs '
      [.[].jobs[] | select(.name == "image" or (.name | startswith("Publish TEST / "))) | select(.conclusion == "success" and
        any(.steps[]; .name == "Publish qualified current main to moving TEST" and .conclusion == "success"))] |
      sort_by([.run_attempt,.id]) | reverse | .[] | [.run_attempt,.id,.name] | @tsv')
  while IFS=$'\t' read -r qualification_attempt job name; do
    [[ -n "$job" ]] || continue
    attempt_status=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$QUALIFICATION_RUN/attempts/$qualification_attempt" --jq .conclusion)
    [[ "$attempt_status" == success ]] || continue
    if [[ "$name" =~ ^"Publish TEST / "(sha-${tag_sha}-${QUALIFICATION_RUN}-[1-9][0-9]*)" / "(sha256:[0-9a-f]{64})$ ]]; then
      printf '%s %s %s\n' "$tag_sha" "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
      exit 0
    fi
    [[ "$name" == image ]] || continue
    qualified_tag="sha-$tag_sha-$QUALIFICATION_RUN-$qualification_attempt"
    digest=$(gh api "${log_options[@]}" "repos/$GITHUB_REPOSITORY/actions/jobs/$job/logs" |
      awk -v tag="$qualified_tag:" '$2 == tag && $3 == "digest:" && $5 == "size:" { print $4 }' |
      sort -u)
    [[ -n "$digest" ]] || continue
    [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || exit 1
    printf '%s %s %s\n' "$tag_sha" "$qualified_tag" "$digest"
    exit 0
  done <<<"$producers"
done
echo "No successful qualification matches the stable version $VERSION" >&2
exit 1
