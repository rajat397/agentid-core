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
tag="$(git describe --tags --abbrev=0 2>/dev/null || echo dev)"
download_html="$(printf '%s\n' \
  "export AGENTID_VERSION=${tag} INSTALL_DIR=\"\$HOME/.agentid/bin\"" \
  'curl -fsSL https://raw.githubusercontent.com/rajat397/agentid-core/main/scripts/install.sh -o /tmp/agentid-install.sh' \
  'AGENTID_VERSION="$AGENTID_VERSION" INSTALL_DIR="$INSTALL_DIR" bash /tmp/agentid-install.sh' \
  '# direct binaries, Homebrew and container for the same tag:' \
  "https://github.com/rajat397/agentid-core/releases/tag/${tag}" \
  "brew install https://github.com/rajat397/agentid-core/releases/download/${tag}/agentid.rb" \
  "docker pull ghcr.io/rajat397/agentid-core:${tag}" | escape)"

"$GO_BIN" run ./tools/capturesync "$OUT" "$demo_html" "$evidence_html" "$pq_html" "$flow_allow" "$download_html"

