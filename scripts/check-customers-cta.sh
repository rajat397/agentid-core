#!/usr/bin/env bash
# CTA publish gate for /customers (BUILD-SPEC): the design-partner mailto
# must carry a real monitored address before deploy. While the source (or
# the built dist/customers tree) still contains PARTNER_EMAIL_TBD this
# script lists every hit and exits 1 — deploy stays red BY DESIGN until
# the founder supplies the address (external blocker B-2).
#
# Usage: check-customers-cta.sh [file-or-directory]
#   default: playground/customers/index.html (tracked source)
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:-$REPO/playground/customers/index.html}"

if [ ! -e "$TARGET" ]; then
  echo "check-customers-cta: target not found: $TARGET" >&2
  exit 1
fi

hits="$(grep -rn 'PARTNER_EMAIL_TBD' "$TARGET" 2>/dev/null || true)"
if [ -n "$hits" ]; then
  echo "FAIL: PARTNER_EMAIL_TBD present in $TARGET — design-partner CTA gate (founder address pending, blocker B-2):" >&2
  printf '%s\n' "$hits" >&2
  exit 1
fi
echo "PASS: no PARTNER_EMAIL_TBD in $TARGET"
