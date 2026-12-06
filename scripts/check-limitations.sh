#!/usr/bin/env bash
# Enforce LIMITATIONS exists + honest discovered scope + project-wide update rule.
set -euo pipefail

cd "$(git rev-parse --show-toplevel 2>/dev/null || echo .)"
LIM=docs/LIMITATIONS.md
RULE_FILE=CONTRIBUTING.md

fail() { echo "LIMITATIONS CHECK FAILED: $1" >&2; exit 1; }

[ -f "$LIM" ] || fail "missing $LIM"
[ -s "$LIM" ] || fail "$LIM empty"

# Project-wide rule itself must be present + point at this file.
grep -qi "keep LIMITATIONS current" "$RULE_FILE" 2>/dev/null || \
grep -qi "update docs/LIMITATIONS.md on every task" "$RULE_FILE" 2>/dev/null || \
grep -qi "Project-wide rule: keep LIMITATIONS current" "$RULE_FILE" 2>/dev/null || \
fail "project-wide LIMITATIONS rule missing in $RULE_FILE"

# Discovered honesty must remain recorded.
grep -qi "cannot prove exactly-once" "$LIM" || fail "must record cannot prove exactly-once"
grep -qi "no atomic cross-system proof" "$LIM" || fail "must record no atomic cross-system proof"
grep -qi "local authorization receipt" "$LIM" || fail "must record local authorization receipt != downstream success"
grep -qi "allowed_pending" "$LIM" || fail "must record S2-03 allowed_pending"
grep -qiE "NOT exactly-once|not exactly-once" "$LIM" || fail "must record NOT exactly-once"
grep -qiE "appendDownstreamResult.*unwired|appendDownstreamResult.*not.*wired|unwired" "$LIM" || fail "must record appendDownstreamResult unwired / S2-03 partial"
grep -qi "S2-03 partial" "$LIM" || fail "must record S2-03 partial"
grep -qiE "not KMS/HSM|not KMS|not SOC2|not published" "$LIM" || fail "must record honesty scope"

# Must not claim completed discoveries that contradict limitations.
! grep -qiE "S2-03 (is )?complete|S2-03 closed|S2-03 done" "$LIM" || fail "must not claim S2-03 complete"
! grep -qiE "exactly-once downstream (is )?(claimed|proven|closed)" "$LIM" || fail "must not claim exactly-once downstream"
! grep -qiE "F1 (and )?F2 (globally )?closed|P0 F1(/F2| and F2)? (is )?(globally )?closed|P0 F2 (is )?(globally )?closed" "$LIM" || fail "must not claim P0 closed"

echo "LIMITATIONS CHECK PASSED"
