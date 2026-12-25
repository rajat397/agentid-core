#!/usr/bin/env bash
# Tier-3 gate (minutes): the exact commit-boundary checks. Always run before declaring a slice done.
set -euo pipefail
changed="$(git status --porcelain -- '*.go' | sed 's/^...//' | sort -u)"
if [ -n "$changed" ]; then
  unformatted="$(gofmt -l $changed)"
  if [ -n "$unformatted" ]; then echo "gofmt: unformatted files:"; echo "$unformatted"; exit 1; fi
fi
go vet ./...
go test ./... -count=1 -timeout 300s
if [ -d optional/spire ]; then (cd optional/spire && go build ./...); fi
bash scripts/check-limitations.sh
