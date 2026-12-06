#!/usr/bin/env bash
# Claims-register enforcement for agentid-core.
#
# Every rule in docs/reference/claims-register.md is checked here against all
# tracked text files (generated playground/dist excluded). A hit outside the
# documented honest contexts and file allowlists fails the build.
#
# Assumptions (recorded, not hidden): only committed files are scanned
# (`git ls-files`), so stage new docs with `git add` before trusting a local
# run; filenames are assumed to contain no spaces or newlines (none exist
# today) — hence plain `xargs grep` instead of `-0`.
set -euo pipefail

cd "$(dirname "$0")/.."

tracked() {
  git ls-files | grep -vE '^(playground/dist/|playground/node_modules/|node_modules/)' || true
}

violations=0
rule() {
  local id="$1" pattern="$2" honest="$3" allowed="$4"
  local hits
  hits="$(tracked | xargs grep -niE "$pattern" 2>/dev/null || true)"
  if [ -z "$hits" ]; then
    echo "PASS: $id clean"
    return
  fi
  local bad
  bad="$(printf '%s\n' "$hits" | grep -viE "$honest" | grep -vE "$allowed" || true)"
  if [ -n "$bad" ]; then
    echo "FAIL: $id"
    printf '%s\n' "$bad"
    violations=1
  else
    echo "PASS: $id clean (allowlisted contexts only)"
  fi
}

SELF='^(scripts/check-limitations\.sh:|docs/reference/claims-register\.md|docs/reference/claims-check-evidence\.md|scripts/check-claims\.sh|internal/agentid/claims_check_test\.go|playground/src/ux-regressions\.test\.ts):'
rule "R1" 'certif(y|ies|ied|ication|ier)\b' 'uncertified|certifier narrowing|not .*certif|no .*certif|certificate' "$SELF"
rule "R2" 'SOC ?2|ISO ?27001|ISO ?42001' 'design targets?|customer deployment responsibilities|not SOC|not a SOC|not a certif|readiness evidence only' "$SELF"'|^docs/security/threat-model\.md:|^docs/reference/soc2-readiness\.md:|^docs/reference/iso-self-gap\.md:|^internal/agentid/(soc2_readiness_test|iso_gap_test)\.go:'
rule "R3" 'FedRAMP|HITRUST|Common Criteria|EUCC' 'No FedRAMP|deferred|meaningless|structurally|post-funding|named .* requires|not SOC' "$SELF"
rule "R4" 'tamper-proof|tamper proof|unhackable|military-grade|bank-grade' 'not tamper-proof|not claimed|rather than tamper-proof|is not that|NIST p\.5|How can we ensure|not achievable|never overclaim|p\.5 \(tamper-proof|:[0-9]+: *>' "$SELF"
rule "R5" 'trusted by [A-Za-z]|customer logos|testimonials' 'Not claimed|must not be fabricated|not\.toContain' "$SELF"'|^playground/src/ux-regressions\.test\.ts:'
rule "R6" 'guarantee(ing|d|s)?\b' 'no .*guarantee' "$SELF"
rule "R7" 'SLSA ?(Build ?)?(Level|L) ?[123]' 'noXmatchXpossible' "$SELF"

# R8: LIMITATIONS discovered-scope + project-wide update rule.
bash "$(git rev-parse --show-toplevel 2>/dev/null || echo .)/scripts/check-limitations.sh" || violations=1
if [ -f scripts/require-limitations-update.sh ]; then echo "R9 scripts/require-limitations-update.sh present"; fi

if [ "$violations" -ne 0 ]; then
  echo "CLAIMS CHECK FAILED" >&2
  exit 1
fi
echo "ALL CLAIMS GATES PASSED"
