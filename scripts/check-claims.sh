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
# Homoglyph normalization (P21-R05 adversarial): fold Unicode hyphens to
# ASCII '-' and strip zero-width/format chars before matching, so
# lookalike spellings of banned phrases still hit.
normalize() {
  if ! command -v perl >/dev/null 2>&1; then
    echo "FAIL: normalize: perl is required for homoglyph folding (fail-closed)" >&2
    exit 1
  fi
  # Fold Unicode hyphens/dashes, fullwidth forms, Cyrillic/Greek Latin
  # lookalikes; strip zero-width/format/variation characters.
  perl -CSD -pe '
    s/[\x{2010}-\x{2015}\x{FE58}\x{FE63}]/-/g;
    s/[\x{00A0}\x{2000}-\x{200A}\x{202F}\x{205F}\x{3000}]/ /g;
    s/[\x{FF01}-\x{FF5E}]/chr(ord($&) - 0xFEE0)/ge;
    s/[\x{200B}-\x{200F}\x{2060}-\x{2064}\x{2066}-\x{206F}\x{FE00}-\x{FE0F}\x{FEFF}\x{180E}\x{00AD}\x{061C}]//g;
    s/\x{0441}/c/g; s/\x{0430}/a/g; s/\x{0435}/e/g; s/\x{043E}/o/g;
    s/\x{0440}/p/g; s/\x{0445}/x/g; s/\x{0443}/y/g; s/\x{0456}/i/g;
    s/\x{0458}/j/g; s/\x{0455}/s/g; s/\x{04BB}/h/g; s/\x{0501}/d/g;
    s/\x{043C}/m/g; s/\x{0442}/t/g; s/\x{043A}/k/g; s/\x{043D}/h/g;
    s/\x{0432}/b/g; s/\x{0433}/r/g; s/\x{0437}/3/g; s/\x{043F}/n/g;
    s/\x{0410}/A/g; s/\x{0412}/B/g; s/\x{0415}/E/g; s/\x{0417}/3/g;
    s/\x{041A}/K/g; s/\x{041C}/M/g; s/\x{041D}/H/g; s/\x{041E}/O/g;
    s/\x{0420}/P/g; s/\x{0421}/C/g; s/\x{0422}/T/g; s/\x{0425}/X/g;
    s/\x{03BF}/o/g; s/\x{03B1}/a/g; s/\x{03B5}/e/g; s/\x{03B9}/i/g;
    s/\x{03C0}/n/g; s/\x{03C3}/o/g; s/\x{03C2}/c/g;
    s/\x{03BA}/k/g; s/\x{03BC}/u/g; s/\x{03BD}/v/g; s/\x{03C1}/p/g;
    s/\x{03C4}/t/g; s/\x{03C7}/x/g; s/\x{03C5}/u/g; s/\x{039F}/O/g;
    s/\x{0391}/A/g; s/\x{0392}/B/g; s/\x{0395}/E/g; s/\x{0399}/I/g;
    s/\x{039A}/K/g; s/\x{039C}/M/g; s/\x{039D}/N/g; s/\x{03A1}/P/g;
    s/\x{03A4}/T/g; s/\x{03A5}/Y/g; s/\x{03A7}/X/g; s/\x{03B2}/B/g;
  '
}
# Build the normalized corpus once (all rules share it).
NORMDIR="$(mktemp -d)"
trap 'rm -rf "$NORMDIR"' EXIT
tracked | while read -r f; do
  mkdir -p "$NORMDIR/$(dirname "$f")"
  if grep -Iq . "$f" 2>/dev/null; then
    normalize < "$f" > "$NORMDIR/$f" || { echo "FAIL: normalize failed for $f" >&2; exit 1; }
  else
    cp "$f" "$NORMDIR/$f" 2>/dev/null || true
  fi
done

rule() {
  local id="$1" pattern="$2" honest="$3" allowed="$4"
  local hits
  hits="$(grep -rniE "$pattern" "$NORMDIR" 2>/dev/null | sed "s|^$NORMDIR/||" || true)"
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

SELF='^(scripts/check-limitations\.sh:|docs/reference/claims-register\.md|docs/reference/claims-check-evidence\.md|scripts/check-claims\.sh|internal/agentid/claims_check_test\.go|internal/agentid/p21_claims_test\.go|playground/src/ux-regressions\.test\.ts:)|^docs/ideal-state/(DESIGN\.md|SPEC\.md|SPEC-90-CLOSING\.md|00-FRAME\.md|points/P21-claim-discipline\.md|specs/P21-claim-discipline\.md|points/P08-one-path\.md|specs/P03-predicates-budgets\.md):|internal/agentid/p21_claims_test\.go:'
rule "R1" '\bcertif(y|ies|ied|ication|ications|ier|ying|iable)\b' 'uncertified|certifier narrowing|not .*certif|no .*certif|certificate' "$SELF"
rule "R2" 'SOC[ -]?2|SOC Type (I|II|III)|ISO(/IEC)?[ -]?27001|ISO[ -]?42001' 'design targets?|customer deployment responsibilities|not SOC|not a SOC|not a certif|readiness evidence only|expects authorised|expects change evidence|without claiming|no endorsement|mapped claim by claim' "$SELF"'|^docs/security/threat-model\.md:|^docs/reference/soc2-readiness\.md:|^docs/reference/iso-self-gap\.md:|^internal/agentid/(soc2_readiness_test|iso_gap_test)\.go:'
rule "R3" 'FedRAMP|HITRUST|Common Criteria|EUCC' 'No FedRAMP|deferred|meaningless|structurally|post-funding|named .* requires|not SOC' "$SELF"
rule "R4" 'tamper[-_ ]?proof|unhackable|military[- ]grade|bank[- ]grade' 'not tamper-proof|not claimed|rather than tamper-proof|is not that|NIST p\.5|How can we ensure|not achievable|never overclaim|p\.5 \(tamper-proof|:[0-9]+: *>' "$SELF"
rule "R5" '\btrusted[- ]by\s*\**\s*[A-Za-z0-9]|customer logos|testimonials' 'Not claimed|must not be fabricated|not\.toContain|no customer logos|no testimonials|invent no customers|never trusted by' "$SELF"'|^playground/src/ux-regressions\.test\.ts:'
rule "R6" 'guarantee(ing|d|s)?\b' 'no[- ].*guarantee|guaranteed grants|would guarantee nothing|never strip both guaranteed' "$SELF"
rule "R7" 'SLSA ?(Build ?)?(Level|L) ?[123]|\bSLSA[- ]Level\b' 'do not claim|No SLSA level wording' "$SELF"

# R8: LIMITATIONS discovered-scope + project-wide update rule (delegated).
if bash "$(git rev-parse --show-toplevel 2>/dev/null || echo .)/scripts/check-limitations.sh"; then echo "PASS: R8 clean (delegated to check-limitations.sh)"; else violations=1; fi
# R9: limitations-update process script must exist (presence is the gate).
if [ ! -f scripts/require-limitations-update.sh ]; then
  echo "FAIL: R9 scripts/require-limitations-update.sh missing"
  violations=1
else
  echo "PASS: R9 scripts/require-limitations-update.sh present"
fi

if [ "$violations" -ne 0 ]; then
  echo "CLAIMS CHECK FAILED" >&2
  exit 1
fi
echo "ALL CLAIMS GATES PASSED"
echo "note: gate pass = vocabulary compliance only, not honesty proof (P21-R06)"
