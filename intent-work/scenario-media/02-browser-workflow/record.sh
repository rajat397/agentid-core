#!/usr/bin/env bash
# Records a real Chrome window (headed, under Xvfb) executing a live gated
# workflow, then extracts screenshots. All processes are bounded and killed.
set -euo pipefail
OUT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$OUT/../../.." && pwd)"
WORK="$(mktemp -d)"
export PATH="/home/rajat/sdk/go1.27.0/bin:$PATH"
export GOMODCACHE="${GOMODCACHE:-/tmp/opencode/gomod}" GOPATH="${GOPATH:-/tmp/opencode/gopath}"
DISPLAY_NUM=:99
cleanup() {
  kill ${CHROME_PID:-} ${BRIDGE_PID:-} ${GATE_PID:-} ${XVFB_PID:-} 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT
cd "$REPO"
go build -o "$WORK/agentid" ./cmd/agentid
go build -o "$WORK/bridge" ./tools/scenariobridge
"$WORK/agentid" mint-dev --out "$WORK/cfg" >/dev/null 2>&1
Xvfb "$DISPLAY_NUM" -screen 0 1024x768x24 > "$WORK/xvfb.log" 2>&1 & XVFB_PID=$!
sleep 2
MCP_TOKEN=demo-token TRYIT_DOWNSTREAM_TOKEN=demo-token "$WORK/agentid" mcp-serve --config "$WORK/cfg/mcp.json" --addr 127.0.0.1:18090 --auth-token-env MCP_TOKEN > "$WORK/gate.log" 2>&1 & GATE_PID=$!
"$WORK/bridge" -page "$OUT/workflow.html" -gate http://127.0.0.1:18090 -token demo-token -addr 127.0.0.1:18095 > "$WORK/bridge.log" 2>&1 & BRIDGE_PID=$!
sleep 1
DISPLAY="$DISPLAY_NUM" google-chrome --ozone-platform=x11 --app=http://127.0.0.1:18095/ \
  --window-size=920,620 --window-position=10,10 --no-first-run --no-default-browser-check \
  --user-data-dir="$WORK/chrome-profile" > "$WORK/chrome.log" 2>&1 & CHROME_PID=$!
sleep 5
ffmpeg -y -loglevel error -f x11grab -video_size 920x620 -framerate 15 -i "${DISPLAY_NUM}.0+10,10" \
  -t 20 -c:v libx264 -pix_fmt yuv420p -movflags +faststart "$OUT/workflow.mp4"
mkdir -p "$OUT/screenshots"
for at in 3 8 13 18; do
  ffmpeg -y -loglevel error -ss "$at" -i "$OUT/workflow.mp4" -frames:v 1 "$OUT/screenshots/at_${at}s.png"
done
echo "recorded $OUT/workflow.mp4"
