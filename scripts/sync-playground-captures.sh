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
evidence_html="$("$GO_BIN" run ./cmd/agentid evidence verify --file "$TMP/bundle.json" 2>/dev/null | escape)"
"$GO_BIN" run ./tools/crosstest > "$TMP/cross.json" 2>/dev/null
pq_html="$("$GO_BIN" run ./cmd/agentid verify-signed --artifact "$TMP/cross.json" 2>/dev/null | escape)"
flow_allow="$("$GO_BIN" run ./cmd/agentid flow-demo --mode allow 2>/dev/null)"

python3 - "$OUT" "$demo_html" "$evidence_html" "$pq_html" "$flow_allow" <<'PYEOF'
import sys, re
path, demo, evidence, pq, flow_allow = sys.argv[1:6]
s = open(path, encoding="utf-8").read()
markers = {
    "DEMO_CAPTURE": demo,
    "EVIDENCE_CAPTURE": evidence,
    "PQ_CAPTURE": pq,
    "FLOW_ALLOW_DATA": flow_allow,
}
for name, body in markers.items():
    pattern = rf"(<!-- {name}_START -->).*?(<!-- {name}_END -->)"
    s = re.sub(pattern, lambda m: m.group(1) + "\n" + body + "\n" + m.group(2),
               s, flags=re.S)
open(path, "w", encoding="utf-8").write(s)
print("captures synced into", path)
PYEOF

