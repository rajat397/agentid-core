#!/usr/bin/env bash
# DCO gate: every commit in the PR range must carry a valid Signed-off-by.
set -euo pipefail
BASE="${1:-${GITHUB_BASE_REF:-main}}"
HEAD="${2:-HEAD}"
RANGE="${BASE}..${HEAD}"
# In local runs without a fetched base, fall back to the last commit.
if ! git rev-parse --verify "$BASE" >/dev/null 2>&1; then
  RANGE="-1"
fi
missing=0
while IFS= read -r sha; do
  [ -n "$sha" ] || continue
  if ! git log -1 --format='%B' "$sha" | grep -qiE '^Signed-off-by: .+ <.+@.+>$'; then
    echo "DCO missing on $sha: $(git log -1 --format='%s' "$sha")" >&2
    missing=1
  fi
done < <(git log --format='%H' "$RANGE")
if [ "$missing" -ne 0 ]; then
  echo "DCO check failed: add 'Signed-off-by: Name <email>' to each commit" >&2
  exit 1
fi
echo "DCO check passed for $RANGE"
