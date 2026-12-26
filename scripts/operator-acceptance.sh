#!/usr/bin/env bash
# Operator acceptance gate for agentid-core.
#
# A stranger runs this from a fresh clone with only Go installed. It proves
# operator success (can build, enforce, receipt, verify offline, reject bad
# config) as distinct from developer success (`go test ./...` passing).
# Every gate prints PASS/FAIL; the first failure aborts nonzero. Gates run
# the built binary, not `go run`, so exit codes are the binary's own.
set -euo pipefail

cd "$(dirname "$0")/.."

GO_BIN="${GO_BIN:-go}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

# Gate 1: the tree builds with your toolchain.
"${GO_BIN}" build -o "${WORK}/agentid" ./cmd/agentid || fail "go build ./cmd/agentid"
BIN="${WORK}/agentid"
pass "tree builds"

# Gate 2: the binary identifies itself.
VERSION_OUT="$("${BIN}" version)" || fail "agentid version"
echo "${VERSION_OUT}"
pass "version reports"

# Gate 3: end-to-end enforcement with offline-verified receipts.
QS_OUT="$("${BIN}" quickstart --out "${WORK}/quickstart")" || fail "agentid quickstart"
echo "${QS_OUT}"
echo "${QS_OUT}" | grep -q "verify: offline VERIFIED" || fail "quickstart offline verification"
BUNDLE="$(echo "${QS_OUT}" | sed -n 's/^bundle: //p' | head -1)"
[ -n "${BUNDLE}" ] || fail "quickstart bundle path"
pass "quickstart enforces and verifies offline"

# Gate 4: the exported evidence bundle verifies with the standalone command.
"${BIN}" evidence verify --self-consistent --file "${BUNDLE}" || fail "evidence verify"
pass "evidence bundle verifies"

# Gate 5: classical + PQ signatures verify on a real crosstest artifact.
# (verify-signed reads crosstest artifacts, not evidence bundles.)
"${GO_BIN}" build -o "${WORK}/crosstest" ./tools/crosstest || fail "crosstest build"
"${WORK}/crosstest" > "${WORK}/crosstest.json" || fail "crosstest emit"
"${BIN}" verify-signed --artifact "${WORK}/crosstest.json" || fail "verify-signed"
pass "crosstest signatures verify"

# Gate 6: the config validator fails closed on a broken operator config.
printf '{"mode":"enforce"}' > "${WORK}/broken-mcp.json"
set +e
BAD_OUT="$("${BIN}" config check --file "${WORK}/broken-mcp.json" 2>&1)"
BAD_CODE=$?
set -e
[ "${BAD_CODE}" -eq 2 ] || fail "config check exit code on broken config (got ${BAD_CODE})"
echo "${BAD_OUT}" | grep -q "^config invalid:" || fail "config check fail-closed message"
pass "config validator fails closed"

echo "ALL OPERATOR GATES PASSED"
