#!/usr/bin/env bash
# Tier-3 gate (minutes): the exact commit-boundary checks. Always run before declaring a slice done.
set -euo pipefail
changed="$( { git diff --name-only HEAD -- '*.go'; git ls-files --others --exclude-standard -- '*.go'; } | sort -u )"
existing=()
for f in $changed; do [ -f "$f" ] && existing+=("$f"); done
if [ "${#existing[@]}" -gt 0 ]; then
  unformatted="$(gofmt -l "${existing[@]}")"
  if [ -n "$unformatted" ]; then echo "gofmt: unformatted files:"; echo "$unformatted"; exit 1; fi
fi
go vet ./...
# Cross-builds: non-Linux cage stub must compile (S1 review P1).
GOOS=windows go build ./...
GOOS=darwin go build ./...
go test ./... -count=1 -timeout 300s
# Probe-fail seam falsifiers need the cageprobefail tag (§20.8).
go test -tags cageprobefail ./internal/agentid/ -run 'TestCageLimitsLadder' -count=1 -timeout 180s
if [ -d optional/spire ]; then (cd optional/spire && go build ./... && go test ./... -count=1 -timeout 120s); fi
bash scripts/check-limitations.sh
bash scripts/check-claims.sh
# Per-task LIMITATIONS update rule fires whenever a staged set exists
# (pre-commit semantics); on a clean index there is nothing to commit.
if ! git diff --cached --quiet 2>/dev/null; then bash scripts/require-limitations-update.sh; fi
