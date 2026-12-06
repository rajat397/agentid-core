#!/usr/bin/env bash
# Enforced rule: docs/LIMITATIONS.md must be updated on every task (as soon as possible).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
LIM=docs/LIMITATIONS.md
[ -f "$LIM" ] || { echo "BLOCKED: missing $LIM" >&2; exit 1; }
# On commit: require LIMITATIONS staged or already modified in working tree.
if git rev-parse --verify HEAD >/dev/null 2>&1; then
  if ! git diff --name-only HEAD -- "$LIM" | grep -q "$LIM"; then
    if ! git diff --cached --name-only -- "$LIM" | grep -q "$LIM"; then
      echo "BLOCKED: update $LIM on every task; no change detected." >&2
      exit 1
    fi
  fi
fi
bash scripts/check-limitations.sh
echo "LIMITATIONS update rule satisfied"
