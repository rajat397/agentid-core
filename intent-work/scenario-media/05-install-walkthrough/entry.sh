#!/bin/bash
# Two recorded segments around the slow install: segment 1 (install) is a
# labeled time-lapse after the fact; segment 2 (setup -> task -> gate) is
# real-time. Run inside agentid-desktop with /work and /out mounted.
set -u
export DISPLAY=:99
Xvfb :99 -screen 0 1280x800x24 -ac >/tmp/xvfb.log 2>&1 &
sleep 2
openbox >/dev/null 2>&1 &
sleep 1
mkdir -p /work/walk
cp /work/cfg/mandate.yaml /work/cfg/tools.json /work/walk/
rm -f /work/part1.done
xterm -fa "DejaVu Sans Mono" -fs 13 -bg black -fg white -geometry 156x45+0+0 -e bash /work/walkthrough.sh &
sleep 2
ffmpeg -y -loglevel error -f x11grab -video_size 1280x800 -framerate 2 -i :99.0 -t 300 \
  -c:v libx264 -pix_fmt yuv420p /out/seg1-install.mp4 &
SEG1=$!
for i in $(seq 1 300); do
  [ -f /work/part1.done ] && break
  sleep 1
done
sleep 1
kill $SEG1 2>/dev/null || true
wait $SEG1 2>/dev/null || true
ffmpeg -y -loglevel error -f x11grab -video_size 1280x800 -framerate 10 -i :99.0 -t 50 \
  -c:v libx264 -pix_fmt yuv420p -movflags +faststart /out/seg2-workflow.mp4
echo RECORDED
