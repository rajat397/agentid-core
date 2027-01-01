#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${PORT:-8765}"
OUT="${OUT:-/tmp/agentid-playground-shots}"
cd "$REPO"

CHROME="${CHROME_BIN:-}"
if [ -z "$CHROME" ]; then
  for candidate in google-chrome google-chrome-stable chromium chromium-browser; do
    if command -v "$candidate" >/dev/null 2>&1; then
      CHROME="$(command -v "$candidate")"
      break
    fi
  done
fi
if [ -z "$CHROME" ]; then
  echo "no Chrome/Chromium binary found" >&2
  exit 1
fi

mkdir -p "$OUT"
GO_BIN="${GO_BIN:-go}"
"$GO_BIN" build -o "$OUT/staticserve" ./tools/staticserve
"$OUT/staticserve" --addr "127.0.0.1:$PORT" --dir playground/dist >/tmp/agentid-playground-http.log 2>&1 &
server_pid=$!
harness_path="$REPO/playground/dist/__overflow-check.html"
cleanup() {
  kill "$server_pid" 2>/dev/null || true
  rm -f "$harness_path"
}
trap cleanup EXIT
for attempt in $(seq 1 60); do
  if curl -sf -o /dev/null "http://127.0.0.1:$PORT/"; then break; fi
  sleep 0.5
done
if ! curl -sf -o /dev/null "http://127.0.0.1:$PORT/"; then
  echo "playground server did not become ready on port $PORT" >&2
  cat /tmp/agentid-playground-http.log >&2 || true
  exit 1
fi

# Repin (v3 FINAL): assert H1 + receipt pane + cage SVG render at every
# width; at 390 also assert no page-level horizontal overflow. The overflow
# harness is served same-origin from dist (removed on exit) and measures
# element right edges, skipping scroll containers that clip by design
# (cage SVG wrapper, hooks table wrapper, code blocks).
cat > "$harness_path" <<'HTML'
<!DOCTYPE html><meta charset="utf-8"><iframe id="f" src="/" width="390" height="844" style="border:0"></iframe><script>
document.getElementById('f').addEventListener('load', () => {
  setTimeout(() => {
    const doc = document.getElementById('f').contentDocument;
    let maxRight = 0; let worst = '';
    const skip = (el) => el.closest && el.closest('.cage-svg-wrap,.hooks-table-wrap,.quickstart,.mini-term,.terminal-body');
    doc.querySelectorAll('*').forEach((el) => {
      if (skip(el)) return;
      const r = el.getBoundingClientRect();
      if (r.width > 0 && r.right > maxRight) { maxRight = r.right; worst = el.tagName + '.' + (el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className); }
    });
    document.body.innerHTML = '<div id="overflow-result">maxRight=' + Math.round(maxRight) + ' worst=' + worst + '</div>';
  }, 300);
});
</script>
HTML

for spec in 1440x900 768x900 390x844; do
  width="${spec%x*}"
  height="${spec#*x}"
  shot="$OUT/$spec.png"
  "$CHROME" --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --hide-scrollbars \
    --window-size="$width,$height" --screenshot="$shot" \
    "http://127.0.0.1:$PORT/" >/dev/null 2>&1
  if [ ! -s "$shot" ]; then
    echo "missing or empty screenshot: $shot" >&2
    exit 1
  fi
  dom="$("$CHROME" --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage \
    --window-size="$width,$height" --virtual-time-budget=1500 --dump-dom \
    "http://127.0.0.1:$PORT/" 2>/dev/null)"
  if ! grep -q "Every serious agent needs scoped authority, not master keys." <<< "$dom"; then
    echo "v3 H1 did not render at $spec" >&2
    exit 1
  fi
  if ! grep -q "receipt-pane" <<< "$dom"; then
    echo "receipt pane did not render at $spec" >&2
    exit 1
  fi
  if ! grep -q "cage-svg" <<< "$dom"; then
    echo "cage SVG did not render at $spec" >&2
    exit 1
  fi
  echo "ok $spec -> $shot ($(wc -c < "$shot") bytes)"
done

overflow_dom="$("$CHROME" --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage \
  --window-size=500,1000 --virtual-time-budget=4000 --dump-dom \
  "http://127.0.0.1:$PORT/__overflow-check.html" 2>/dev/null)"
max_right="$(grep -o 'maxRight=[0-9]*' <<< "$overflow_dom" | head -1 | cut -d= -f2 || true)"
if [ -z "$max_right" ]; then
  echo "390px overflow harness produced no measurement" >&2
  exit 1
fi
if [ "$max_right" -gt 391 ]; then
  echo "page horizontal overflow at 390px: maxRight=${max_right}px" >&2
  grep -o 'maxRight=[0-9]* worst=[^<]*' <<< "$overflow_dom" >&2 || true
  exit 1
fi
echo "ok 390 overflow check maxRight=${max_right}px"
echo "hero + receipt pane + cage SVG rendered at 1440/768/390; no page h-overflow at 390"
