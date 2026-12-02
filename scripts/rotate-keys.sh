#!/usr/bin/env bash
set -euo pipefail
DIR="${1:-./keys}"
OVERLAP="${2:-3600}"
cd "$(dirname "$0")/.."
GO="${GO:-go}"
"$GO" run ./cmd/agentid rotate --dir "$DIR" --overlap "$OVERLAP" 2>&1
echo "overlap window ${OVERLAP}s: both keys published via /v1/keys until expiry or retired files removed"
