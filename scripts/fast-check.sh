#!/usr/bin/env bash
# Tier-1 feedback loop (seconds): format gate + vet + targeted tests.
# Fails if formatting is dirty, if nothing was vet-checked, or if the -run
# pattern matched zero tests (no false-green).
# Usage: scripts/fast-check.sh 'TestP6|TestP5'
set -euo pipefail
pat="${1:?usage: fast-check.sh <test-regex>}"
changed="$( { git diff --name-only HEAD -- '*.go'; git ls-files --others --exclude-standard -- '*.go'; } | sort -u )"
existing=()
for f in $changed; do [ -f "$f" ] && existing+=("$f"); done
if [ "${#existing[@]}" -gt 0 ]; then
  unformatted="$(gofmt -l "${existing[@]}")"
  if [ -n "$unformatted" ]; then echo "gofmt: unformatted files:"; echo "$unformatted"; exit 1; fi
fi
pkgs="$(for f in "${existing[@]}"; do dirname "$f"; done | sort -u | sed 's#^#./#' | grep -v '^\./optional' || true)"
if [ -z "$pkgs" ]; then pkgs="./internal/agentid ./attest"; fi
go vet $pkgs
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
go test ./internal/agentid -run "$pat" -count=1 -timeout 180s -v >"$out" 2>&1 || { tail -40 "$out"; exit 1; }
runs="$(grep -c '^=== RUN' "$out" || true)"
if [ "$runs" -lt 1 ]; then echo "fast-check: pattern matched zero tests"; tail -20 "$out"; exit 1; fi
tail -3 "$out"
