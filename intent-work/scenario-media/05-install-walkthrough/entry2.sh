#!/bin/bash
set -u
export DISPLAY=:99
Xvfb :99 -screen 0 1280x800x24 -ac >/tmp/xvfb.log 2>&1 &
sleep 2
openbox >/dev/null 2>&1 &
sleep 1
rm -rf /work/walk2 && mkdir -p /work/walk2 && cp /work/cfg/* /work/walk2/
xterm -fa "DejaVu Sans Mono" -fs 13 -bg black -fg white -geometry 156x45+0+0 -e bash /work/walk2.sh &
sleep 2
ffmpeg -y -loglevel error -f x11grab -video_size 1280x800 -framerate 10 -i :99.0 -t 55 \
  -c:v libx264 -pix_fmt yuv420p -movflags +faststart /out/seg2-workflow.mp4
echo RECORDED
