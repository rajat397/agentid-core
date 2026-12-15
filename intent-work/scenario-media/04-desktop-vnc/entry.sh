#!/bin/bash
set -u
export DISPLAY=:99 TOKEN=demo-token TRYIT_DOWNSTREAM_TOKEN=demo-token
Xvfb :99 -screen 0 1280x800x24 -ac >/tmp/xvfb.log 2>&1 &
sleep 2
openbox >/dev/null 2>&1 &
x11vnc -display :99 -forever -shared -rfbport 5900 -nopw -quiet >/dev/null 2>&1 &
sleep 1
cd /work
./agentid mint-dev --out dev >/dev/null 2>&1
./agentid mcp-serve --config dev/mcp.json --addr 127.0.0.1:8090 --auth-token-env TOKEN >/tmp/gate.log 2>&1 &
./bridge -page /work/workflow.html -gate http://127.0.0.1:8090 -token demo-token -addr 127.0.0.1:8095 >/tmp/bridge.log 2>&1 &
sleep 1
pcmanfm /work >/dev/null 2>&1 &
xterm -fa "DejaVu Sans Mono" -fs 13 -bg black -fg white -geometry 96x20+20+30 -e bash /work/term1.sh &
xterm -fa "DejaVu Sans Mono" -fs 13 -bg black -fg white -geometry 96x10+20+470 -e bash /work/term2.sh &
chromium --no-sandbox --disable-gpu --user-data-dir=/tmp/chrome-profile --window-position=470,300 --window-size=790,470 http://127.0.0.1:8095/ >/tmp/chrome.log 2>&1 &
sleep 4
ffmpeg -y -loglevel error -f x11grab -video_size 1280x800 -framerate 12 -i :99.0 -t 30 -c:v libx264 -pix_fmt yuv420p -movflags +faststart /out/desktop-workflow.mp4
echo RECORDED
