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

escape() { sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }

demo_html="$("$GO_BIN" run ./cmd/agentid demo 2>/dev/null | escape)"
"$GO_BIN" run ./cmd/agentid evidence export --demo --out "$TMP/bundle.json" >/dev/null 2>&1
# evidence verify exits 3 for UNVERIFIED (demo bundle, keys not pinned)
# by design (P14 exit semantics); tolerate exactly that, fail on others.
set +e
evidence_html="$("$GO_BIN" run ./cmd/agentid evidence verify --file "$TMP/bundle.json" 2>/dev/null | escape)"
evidence_status=$?
set -e
if [ "$evidence_status" -gt 3 ]; then
  echo "evidence verify capture failed with exit $evidence_status" >&2
  exit "$evidence_status"
fi
"$GO_BIN" run ./tools/crosstest > "$TMP/cross.json" 2>/dev/null
pq_html="$("$GO_BIN" run ./cmd/agentid verify-signed --artifact "$TMP/cross.json" 2>/dev/null | escape)"
flow_allow="$("$GO_BIN" run ./cmd/agentid flow-demo --mode allow 2>/dev/null)"
tag="$(git describe --tags --abbrev=0 2>/dev/null || true)"
if [ -z "$tag" ] || [ "$tag" = "dev" ]; then
  echo "sync-playground-captures: no release tag found (git describe failed); refusing to emit dev URLs" >&2
  exit 1
fi
# Pinned DOWNLOAD forms (v2): primary Homebrew, secondary signed installer,
# tertiary container — all for the same release tag, never hand-typed.
download_html="$(printf '%s\n' \
  '# Homebrew (checksum-verified formula):' \
  "brew install https://github.com/rajat397/agentid-core/releases/download/${tag}/agentid.rb" \
  'agentid quickstart --out ./quickstart' \
  '# Signed installer (needs cosign; verifies Sigstore signature + checksum):' \
  "AGENTID_VERSION=${tag} bash <(curl -fsSL https://github.com/rajat397/agentid-core/releases/download/${tag}/install.sh)" \
  'export PATH="$HOME/.agentid/bin:$PATH"' \
  'agentid quickstart --out ./quickstart' \
  '# Container for the same tag:' \
  "docker pull ghcr.io/rajat397/agentid-core:${tag}" \
  "https://github.com/rajat397/agentid-core/releases/tag/${tag}" | escape)"
# Hero shows the primary lines only; substituted between HERO_INSTALL markers
# below (tools/capturesync stays untouched and knows only DOWNLOAD_CAPTURE).
hero_html="$(printf '%s\n' \
  "brew install https://github.com/rajat397/agentid-core/releases/download/${tag}/agentid.rb" \
  'agentid quickstart --out ./quickstart' | escape)"
printf '%s' "$hero_html" > "$TMP/hero.html"

"$GO_BIN" run ./tools/capturesync "$OUT" "$demo_html" "$evidence_html" "$pq_html" "$flow_allow" "$download_html"

python3 - "$OUT" "$TMP/hero.html" <<'PY'
import re, sys
path, hero_path = sys.argv[1], sys.argv[2]
body = open(hero_path).read().rstrip("\n")
s = open(path).read()
pat = re.compile(r"(?s)(<!-- HERO_INSTALL_START -->).*?(<!-- HERO_INSTALL_END -->)")
if not pat.search(s):
    sys.exit(f"HERO_INSTALL markers not found in {path}")
s2 = pat.sub(lambda m: m.group(1) + "\n" + body + "\n" + m.group(2), s, count=1)
open(path, "w").write(s2)
print("hero install synced into", path)
PY

