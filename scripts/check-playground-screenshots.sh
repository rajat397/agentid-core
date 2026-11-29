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
python3 -m http.server "$PORT" --directory playground/dist >/tmp/agentid-playground-http.log 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true' EXIT
for attempt in $(seq 1 20); do
  if curl -sf -o /dev/null "http://127.0.0.1:$PORT/"; then break; fi
  sleep 0.5
done
if ! curl -sf -o /dev/null "http://127.0.0.1:$PORT/"; then
  echo "playground server did not become ready on port $PORT" >&2
  exit 1
fi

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
  if ! python3 -c 'import sys; sys.exit(0 if "sequence-step" in sys.stdin.read() else 1)' <<< "$dom"; then
    echo "journey did not render at $spec" >&2
    exit 1
  fi
  echo "ok $spec -> $shot ($(wc -c < "$shot") bytes)"
done
echo "journey rendered at 1440/768/390"
