#!/usr/bin/env bash
# Tier-1 feedback loop (seconds): targeted tests + vet + format on changed Go files.
# Usage: scripts/fast-check.sh 'TestP6|TestP5'
set -euo pipefail
pat="${1:?usage: fast-check.sh <test-regex>}"
changed="$(git diff --name-only -- '*.go' 2>/dev/null || true)"
if [ -n "$changed" ]; then gofmt -l $changed; fi
go vet ./internal/agentid
go test ./internal/agentid -run "$pat" -count=1 -timeout 180s
