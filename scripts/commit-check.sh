#!/usr/bin/env bash
# Tier-3 gate (minutes): the exact commit-boundary checks. Always run before declaring a slice done.
set -euo pipefail
go vet ./internal/agentid
go test ./... -count=1 -timeout 300s
bash scripts/check-limitations.sh
