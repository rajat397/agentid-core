#!/usr/bin/env bash
# Open a real, visible terminal window on the user's desktop that an agent
# can drive. Bridge: a tmux session (the agent sends keys) -> gotty (web
# terminal) -> a real Chrome (X11) window on $DISPLAY.
#
# Usage:
#   tools/live-terminal.sh                    # open the window
#   tools/live-terminal.sh --no-open          # just the tmux + gotty bridge
#   tools/live-terminal.sh --record FILE [--seconds N]
# Drive it with: tmux send-keys -t $SESSION 'cmd' Enter
set -euo pipefail
SESSION="${SESSION:-agentid-live}"
PORT="${PORT:-18099}"
GOTTY="${GOTTY:-/tmp/opencode/gopath/bin/gotty}"
CHROME_PROFILE="${CHROME_PROFILE:-/tmp/opencode/chrome-live-profile}"
open=1
record=""
seconds=4
while [ $# -gt 0 ]; do
  case "$1" in
    --no-open) open=0 ;;
    --record) record="$2"; shift ;;
    --seconds) seconds="$2"; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
tmux has-session -t "$SESSION" 2>/dev/null || tmux new-session -d -s "$SESSION" bash
if ! timeout 3 curl -sf -o /dev/null "http://127.0.0.1:${PORT}/" 2>/dev/null; then
  ( setsid "$GOTTY" -a 127.0.0.1 -p "$PORT" -w tmux attach -t "$SESSION" \
      >/tmp/gotty-live.log 2>&1 < /dev/null & )
  for _ in $(seq 1 30); do
    timeout 2 curl -sf -o /dev/null "http://127.0.0.1:${PORT}/" 2>/dev/null && break
    sleep 0.5
  done
fi
if [ "$open" = 1 ]; then
  ( setsid google-chrome --ozone-platform=x11 --user-data-dir="$CHROME_PROFILE" \
      --no-first-run --no-default-browser-check --window-size=1000,700 --window-position=80,80 \
      "http://127.0.0.1:${PORT}/" >/tmp/chrome-live.log 2>&1 < /dev/null & )
  sleep 4
fi
if [ -n "$record" ]; then
  timeout 30 ffmpeg -y -loglevel error -f x11grab -video_size 1000x700 -framerate 12 \
    -i "${DISPLAY:-:0}.0+80,80" -t "$seconds" -c:v libx264 -pix_fmt yuv420p "$record"
  echo "recorded $record"
fi
echo "terminal window: http://127.0.0.1:${PORT}/ (session $SESSION)"
