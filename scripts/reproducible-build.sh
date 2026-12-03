#!/usr/bin/env bash
# Reproducible-build experiment (honest): build the Go core twice with
# identical inputs and compare digests. Uses build-release.sh flags.
set -euo pipefail
cd "$(dirname "$0")/.."
GO="${GO:-go}"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT

bash scripts/build-release.sh v0.0.0-repro "$W/a" >/dev/null
bash scripts/build-release.sh v0.0.0-repro "$W/b" >/dev/null

A=$(sha256sum "$W/a/agentid_v0.0.0-repro_linux_amd64" | awk '{print $1}')
B=$(sha256sum "$W/b/agentid_v0.0.0-repro_linux_amd64" | awk '{print $1}')
go_version="$($GO version)"
echo "Go version: $go_version"
echo "build A: $A"
echo "build B: $B"
if [ "$A" = "$B" ]; then
  echo "RESULT: PASS (bit-identical rebuild, linux/amd64)"
else
  echo "RESULT: PARTIAL (not bit-identical; see record)"
  exit 3
fi
