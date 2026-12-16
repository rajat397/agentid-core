#!/bin/bash
# One continuous take: a human types every command in a real terminal; the
# recording stops when the driver finishes (install duration varies).
set -u
export DISPLAY=:99
Xvfb :99 -screen 0 1280x800x24 -ac >/tmp/xvfb.log 2>&1 &
sleep 2
openbox >/dev/null 2>&1 &
sleep 1
rm -rf /work/walk3 && mkdir -p /work/walk3 && cp /work/cfg/* /work/walk3/
cd /work/walk3
git init -q -b main .
printf 'API_KEY=sk-live-demo\n' > .env
git add .env && git -c user.email=demo@example.com -c user.name=demo commit -q -m seed
printf 'set -g remain-on-exit on\nset -g status off\n' > /work/tmux.conf
xterm -fa "DejaVu Sans Mono" -fs 13 -bg black -fg white -geometry 156x45+0+0 \
  -e tmux -f /work/tmux.conf new-session -s demo bash &
sleep 2
ffmpeg -y -loglevel error -f x11grab -video_size 1280x800 -framerate 12 -i :99.0 -t 900 \
  -c:v libx264 -pix_fmt yuv420p -movflags +faststart /out/install-walkthrough.mp4 &
FFMPEG=$!
sleep 1
bash /work/driver.sh >/tmp/driver.log 2>&1
DRIVER_STATUS=$?
sleep 2
kill -INT $FFMPEG 2>/dev/null || true
wait $FFMPEG 2>/dev/null || true
echo "driver status $DRIVER_STATUS"
echo RECORDED
