#!/usr/bin/env bash
# Records a REAL terminal (gotty PTY served as a web terminal) inside a REAL
# headed Chrome window on Xvfb, executing the agentid Git-MCP workflow.
# Every process is bounded and killed by trap. Output: terminal-workflow.mp4.
set -euo pipefail
OUT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$OUT/../../.." && pwd)"
WORK="$(mktemp -d)"
export PATH="/home/rajat/sdk/go1.27.0/bin:/tmp/opencode/gopath/bin:$PATH"
export GOMODCACHE="${GOMODCACHE:-/tmp/opencode/gomod}" GOPATH="${GOPATH:-/tmp/opencode/gopath}"
DISPLAY_NUM=:99
cleanup() {
  kill ${CHROME_PID:-} ${GOTTY_PID:-} ${XVFB_PID:-} 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT
cd "$REPO"
go build -o "$WORK/agentid" ./cmd/agentid
# Demo repo with a secret-bearing file.
mkdir -p "$WORK/repo"
git -C "$WORK/repo" init -q -b main
printf 'API_KEY=sk-live-demo\n' > "$WORK/repo/.env"
git -C "$WORK/repo" add .env
git -C "$WORK/repo" -c user.email=demo@example.com -c user.name=demo commit -q -m seed
printf 'changed by agent\n' >> "$WORK/repo/.env"
"$WORK/agentid" compile --mandate "$OUT/cfg/mandate.yaml" --tools "$OUT/cfg/tools.json" --out "$WORK/bundle" >/dev/null
python3 - "$WORK" <<'PY'
import json, sys
work = sys.argv[1]
path = work + "/bundle/mcp.json"
doc = json.load(open(path))
doc["evidence_dir"] = work + "/evidence"
json.dump(doc, open(path, "w"), indent=2)
PY
cat > "$WORK/terminal-demo.sh" <<DEMO
#!/usr/bin/env bash
REPO=$WORK/repo
AGENTID=$WORK/agentid
export GIT_DEMO_TOKEN=demo
clear
echo "== agentid: real terminal, real MCP server, signed mandate =="
echo
echo "\$ git log --oneline        # before"
git -C "\$REPO" log --oneline
echo
echo "\$ agent asks: read repo status  (allowed)"
{
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo","version":"0"}}}'
  sleep 1
  printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  sleep 1
  printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"git_status\",\"arguments\":{\"repo_path\":\"\$REPO\"}}}"
  sleep 2
  printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"git_commit\",\"arguments\":{\"repo_path\":\"\$REPO\",\"message\":\"wip by agent\"}}}"
  sleep 2
} | "\$AGENTID" wrap --config $WORK/bundle/mcp.json -- uvx mcp-server-git --repository "\$REPO" 2>/dev/null | grep -E '"id":(3|5)' | cut -c1-150
echo
echo "\$ git log --oneline        # after: commit was DENIED, nothing changed"
git -C "\$REPO" log --oneline
echo
echo "\$ agentid receipts summary"
"\$AGENTID" receipts summary --sink $WORK/evidence 2>&1 | tail -3
echo
echo "== done =="
DEMO
chmod +x "$WORK/terminal-demo.sh"
Xvfb "$DISPLAY_NUM" -screen 0 1024x768x24 > "$WORK/xvfb.log" 2>&1 & XVFB_PID=$!
sleep 2
gotty -a 127.0.0.1 -p 18097 bash -c "sleep 3; bash $WORK/terminal-demo.sh; sleep 6" > "$WORK/gotty.log" 2>&1 & GOTTY_PID=$!
sleep 2
DISPLAY="$DISPLAY_NUM" google-chrome --ozone-platform=x11 --app=http://127.0.0.1:18097/ \
  --window-size=1000,720 --window-position=10,10 --no-first-run --no-default-browser-check \
  --user-data-dir="$WORK/chrome-profile" > "$WORK/chrome.log" 2>&1 & CHROME_PID=$!
sleep 6
ffmpeg -y -loglevel error -f x11grab -video_size 1000x720 -framerate 12 -i "${DISPLAY_NUM}.0+10,10" \
  -t 28 -c:v libx264 -pix_fmt yuv420p -movflags +faststart "$OUT/terminal-workflow.mp4"
mkdir -p "$OUT/screenshots"
for at in 8 14 20 26; do
  ffmpeg -y -loglevel error -ss "$at" -i "$OUT/terminal-workflow.mp4" -frames:v 1 "$OUT/screenshots/at_${at}s.png"
done
echo "recorded $OUT/terminal-workflow.mp4"
