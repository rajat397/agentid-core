#!/usr/bin/env bash
# CTA publish gate for /customers: the design-partner CTA is a GitHub
# Discussions link (founder decision 2027-01-02, replacing the mailto
# placeholder route). Gate fails if the placeholder token remains, if the
# discussions CTA is absent, or if a mailto sneaks back in.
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

fail=0
if grep -rn 'PARTNER_EMAIL_TBD' "$TARGET" >/dev/null 2>&1; then
  echo "FAIL: PARTNER_EMAIL_TBD still present in $TARGET" >&2
  fail=1
fi
if grep -rn 'mailto:' "$TARGET" >/dev/null 2>&1; then
  echo "FAIL: mailto present in $TARGET (CTA route is GitHub Discussions)" >&2
  fail=1
fi
count="$(grep -ro 'href="https://github.com/rajat397/agentid-core/discussions"' "$TARGET" 2>/dev/null | wc -l | tr -d ' ')"
if [ "$count" != "1" ]; then
  echo "FAIL: expected exactly 1 discussions CTA in $TARGET, found $count" >&2
  fail=1
fi
if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "PASS: discussions CTA present exactly once, no placeholder/mailto in $TARGET"
