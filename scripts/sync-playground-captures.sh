#!/usr/bin/env bash
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"
GO_BIN="${GO:-go}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# By default regenerate the checked-in page. CI sets PLAYGROUND_INDEX_OUT to a
# build-only file so regeneration never mutates a tracked source silently.
SOURCE="$REPO/playground/index.html"
OUT="${PLAYGROUND_INDEX_OUT:-$SOURCE}"
mkdir -p "$(dirname "$OUT")"
if [ "$OUT" != "$SOURCE" ]; then cp "$SOURCE" "$OUT"; fi
# Customers page shares the same QS_VERIFY_CAPTURE body (single run above):
# PLAYGROUND_CUSTOMERS_OUT defaults to the tracked source (ADR-C1).
CUSTOMERS_SOURCE="$REPO/playground/customers/index.html"
CUSTOMERS_OUT="${PLAYGROUND_CUSTOMERS_OUT:-$CUSTOMERS_SOURCE}"
mkdir -p "$(dirname "$CUSTOMERS_OUT")"
if [ "$CUSTOMERS_OUT" != "$CUSTOMERS_SOURCE" ]; then cp "$CUSTOMERS_SOURCE" "$CUSTOMERS_OUT"; fi

escape() { sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }

tag="$(git describe --tags --abbrev=0 2>/dev/null || true)"
if [ -z "$tag" ] || [ "$tag" = "dev" ]; then
  echo "sync-playground-captures: no release tag found (git describe failed); refusing to emit dev URLs" >&2
  exit 1
fi
capture_date="$(date -u +%F)"

# Hero/try-brew share one generator value (never hand-typed): the primary
# tag-URL brew line plus the quickstart line.
hero_html="$(printf '%s\n' \
  "brew install https://github.com/rajat397/agentid-core/releases/download/${tag}/agentid.rb" \
  'agentid quickstart --out ./quickstart' | escape)"
printf '%s' "$hero_html" > "$TMP/hero.html"

# Signed-installer rung shares the same tag (never hand-typed): version env,
# curl URL, PATH export and the cosign verify-blob line verbatim from
# scripts/install.sh with the version substituted by $tag.
cat > "$TMP/installer.raw" <<EOF
AGENTID_VERSION=${tag} bash <(curl -fsSL https://github.com/rajat397/agentid-core/releases/download/${tag}/install.sh)
export PATH="\$HOME/.agentid/bin:\$PATH"
# Manual verify (the installer above already does this internally; lines below
# are self-contained for readers who want to check the manifest themselves):
curl -fsSLO https://github.com/rajat397/agentid-core/releases/download/${tag}/SHA256SUMS
curl -fsSLO https://github.com/rajat397/agentid-core/releases/download/${tag}/SHA256SUMS.sigstore.json
cosign verify-blob \\
  --bundle SHA256SUMS.sigstore.json \\
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \\
  --certificate-identity-regexp "^https://github.com/rajat397/agentid-core/.github/workflows/release.yml@refs/tags/${tag}\$" \\
  SHA256SUMS
EOF
escape < "$TMP/installer.raw" > "$TMP/installer.html"

# One quickstart run feeds BOTH the S5 witness capture and the S1 hero pane
# receipt id (same-run token replacement below), so they cannot drift.
"$GO_BIN" build -o "$TMP/agentid" ./cmd/agentid
mkdir -p "$TMP/work"
(cd "$TMP/work" && "$TMP/agentid" quickstart --out ./quickstart) > "$TMP/quickstart.out" 2>/dev/null
if ! grep -q 'downstream_calls_denied=0' "$TMP/quickstart.out"; then
  echo "sync-playground-captures: downstream_calls_denied=0 absent from quickstart output; refusing to emit capture" >&2
  cat "$TMP/quickstart.out" >&2
  exit 1
fi
if ! grep -q 'downstream_calls_allowed=1' "$TMP/quickstart.out"; then
  echo "sync-playground-captures: downstream_calls_allowed=1 absent from quickstart output; refusing to emit capture" >&2
  cat "$TMP/quickstart.out" >&2
  exit 1
fi
pane_receipt_id="$(sed -n 's/^first denied receipt: //p' "$TMP/quickstart.out" | head -1)"
if [ -z "$pane_receipt_id" ]; then
  echo "sync-playground-captures: no denied receipt id in quickstart output; refusing to emit pane id" >&2
  exit 1
fi
{
  printf 'Regenerated at build · tag %s · %s · source: agentid quickstart — rerun to reproduce; receipt ids and timings vary per run\n' "$tag" "$capture_date"
  cat "$TMP/quickstart.out"
} | escape > "$TMP/quickstart.html"

# Self-consistent verify verdict from the SAME run's bundle.
(cd "$TMP/work" && "$TMP/agentid" evidence verify --file ./quickstart/quickstart-bundle.json --self-consistent) > "$TMP/qsverify.out" 2>/dev/null
if ! grep -q 'evidence bundle VERIFIED' "$TMP/qsverify.out"; then
  echo "sync-playground-captures: self-consistent verify did not print VERIFIED; refusing to emit capture" >&2
  cat "$TMP/qsverify.out" >&2
  exit 1
fi
escape < "$TMP/qsverify.out" > "$TMP/qsverify.html"

# Second verifier (default vectors): exit 3 = 1 pending-pq entry, tolerated;
# any other non-zero (mismatch/load) fails loud.
set +e
python3 tools/second-verifier/verify.py > "$TMP/second.out" 2>/dev/null
second_status=$?
set -e
if [ "$second_status" -ne 0 ] && [ "$second_status" -ne 3 ]; then
  echo "sync-playground-captures: second-verifier failed with exit $second_status" >&2
  cat "$TMP/second.out" >&2
  exit "$second_status"
fi
escape < "$TMP/second.out" > "$TMP/second.html"

# Retired v2 blocks (DEMO/EVIDENCE/PQ/FLOW/DOWNLOAD) are no longer referenced:
# their markers are gone from the v3 DOM, so this script makes no capturesync
# call (tools/capturesync is untouched and simply unused by the v3 sync).
python3 - "$OUT" "$CUSTOMERS_OUT" "$TMP/hero.html" "$TMP/quickstart.html" "$TMP/qsverify.html" "$TMP/second.html" "$TMP/installer.html" "$pane_receipt_id" <<'PY'
import re, sys

path = sys.argv[1]
customers_path = sys.argv[2]
bodies = {
    "HERO_INSTALL": open(sys.argv[3]).read().rstrip("\n"),
    "TRY_BREW": open(sys.argv[3]).read().rstrip("\n"),
    "QUICKSTART_CAPTURE": open(sys.argv[4]).read().rstrip("\n"),
    "QS_VERIFY_CAPTURE": open(sys.argv[5]).read().rstrip("\n"),
    "SECOND_VERIFIER_CAPTURE": open(sys.argv[6]).read().rstrip("\n"),
    "INSTALLER_CAPTURE": open(sys.argv[7]).read().rstrip("\n"),
}
pane_receipt_id = sys.argv[8]
qs_body = bodies["QS_VERIFY_CAPTURE"]

def replace_markers(text, wanted, src):
    for name in wanted:
        body = qs_body if name.startswith("QS_VERIFY_CAPTURE") else bodies[name]
        pat = re.compile(r"(?s)(<!-- " + name + r"_START -->).*?(<!-- " + name + r"_END -->)")
        if not pat.search(text):
            sys.exit(f"{name} markers not found in {src}")
        text = pat.sub(lambda m: m.group(1) + "\n" + body + "\n" + m.group(2), text, count=1)
    return text

def marker_body(text, name):
    m = re.search(r"(?s)<!-- " + name + r"_START -->(.*?)<!-- " + name + r"_END -->", text)
    return m.group(1).strip() if m else None

s = open(path).read()
s = replace_markers(s, list(bodies.keys()), path)

qs = marker_body(s, "QUICKSTART_CAPTURE")
if not qs or "downstream_calls_denied=0" not in qs:
    sys.exit("QUICKSTART_CAPTURE missing downstream_calls_denied=0 after sync")
if pane_receipt_id not in qs:
    sys.exit("pane receipt id not present in QUICKSTART_CAPTURE (same-run check failed)")
pane_pat = re.compile(r"(>receipt )(?:__PANE_RECEIPT_ID__|rcp_[0-9a-f]{64})(<)")
s, pane_n = pane_pat.subn(lambda m: m.group(1) + pane_receipt_id + m.group(2), s, count=1)
if pane_n != 1:
    sys.exit("pane receipt id placeholder (or existing rcp_ id) not found in page; refusing to emit pane id")
if "__PANE_RECEIPT_ID__" in s:
    sys.exit("pane receipt id replacement incomplete")

c = open(customers_path).read()
c = replace_markers(c, ["QS_VERIFY_CAPTURE", "QS_VERIFY_CAPTURE_B"], customers_path)

tech_qs = marker_body(s, "QS_VERIFY_CAPTURE")
s1_qs = marker_body(c, "QS_VERIFY_CAPTURE")
s3_qs = marker_body(c, "QS_VERIFY_CAPTURE_B")
if tech_qs is None or s1_qs is None or s3_qs is None:
    sys.exit("QS_VERIFY_CAPTURE markers missing in tech or customers output")
if not (tech_qs == s1_qs == s3_qs == qs_body.strip()):
    sys.exit("QS verify bodies differ across tech/S1/S3 (same-run check failed)")
if "evidence bundle VERIFIED" not in tech_qs:
    sys.exit("QS verify body missing evidence bundle VERIFIED")
stripped = re.sub(r"(?s)<!-- QS_VERIFY_CAPTURE_START -->.*?<!-- QS_VERIFY_CAPTURE_END -->", "", c)
stripped = re.sub(r"(?s)<!-- QS_VERIFY_CAPTURE_B_START -->.*?<!-- QS_VERIFY_CAPTURE_B_END -->", "", stripped)
stripped = re.sub(r'(?s)<pre[^>]*id="scenario01-transcript"[^>]*>.*?</pre>', "", stripped)
if re.search(r"\d+\s+(receipts|delegations)\b", stripped, re.I):
    sys.exit("customers page carries a receipts/delegations count outside the QS markers")

open(path, "w").write(s)
open(customers_path, "w").write(c)
print(f"captures synced into {path} and {customers_path} (pane receipt {pane_receipt_id})")
PY
