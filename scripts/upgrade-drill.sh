#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
GO="${GO:-go}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

OLD="v0.2.0-drill-old"
NEW="v0.2.0-drill-new"

echo "building $OLD"
CGO_ENABLED=0 "$GO" build -trimpath -ldflags "-s -w -X github.com/rajat397/agentid-core/internal/agentid.BuildVersion=$OLD" -o "$WORK/agentid-old" ./cmd/agentid || fail "build old"
OLD_SHA=$(sha256sum "$WORK/agentid-old" | awk '{print $1}')
"$WORK/agentid-old" version | grep -q "$OLD" || fail "old version mismatch"

echo "building $NEW"
CGO_ENABLED=0 "$GO" build -trimpath -ldflags "-s -w -X github.com/rajat397/agentid-core/internal/agentid.BuildVersion=$NEW" -o "$WORK/agentid-new" ./cmd/agentid || fail "build new"
NEW_SHA=$(sha256sum "$WORK/agentid-new" | awk '{print $1}')
"$WORK/agentid-new" version | grep -q "$NEW" || fail "new version mismatch"

# Simulate upgrade: replace old with new, verify.
cp "$WORK/agentid-new" "$WORK/agentid"
[ "$(sha256sum "$WORK/agentid" | awk '{print $1}')" = "$NEW_SHA" ] || fail "upgrade digest mismatch"
"$WORK/agentid" version | grep -q "$NEW" || fail "upgrade version mismatch"
pass "upgrade to $NEW verified by digest $NEW_SHA"

# Rollback via verified digest (not tag): reinstall old by digest.
cp "$WORK/agentid-old" "$WORK/agentid"
[ "$(sha256sum "$WORK/agentid" | awk '{print $1}')" = "$OLD_SHA" ] || fail "rollback digest mismatch"
"$WORK/agentid" version | grep -q "$OLD" || fail "rollback version mismatch"
pass "rollback to $OLD verified by digest $OLD_SHA"

# Verify bundle still verifies after rollback (evidence path intact).
if ! "$WORK/agentid" quickstart --out "$WORK/qq" 2>&1 | grep -q "offline VERIFIED"; then
  fail "quickstart verify after rollback"
fi
"$WORK/agentid" evidence verify --self-consistent --file "$WORK/qq/quickstart-bundle.json" | grep -q "evidence bundle VERIFIED (" || fail "evidence verify after rollback"
pass "evidence verifies after rollback"

echo "UPGRADE DRILL PASSED"
