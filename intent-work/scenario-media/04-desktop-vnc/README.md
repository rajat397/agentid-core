# 04-desktop-vnc - real desktop environment, recorded, with live VNC

A real desktop environment inside one Docker container: Xvfb X server,
openbox window manager, two xterm terminals, a file manager, Chromium, an
x11vnc server and an ffmpeg recording. Recorded with `ffmpeg -f x11grab`.

- `desktop-workflow.mp4` - 30 s, 1280x800, 12 fps
- `screenshots/at_{6,14,22,28}s.png` - frames from the video
- `Dockerfile` - the desktop image (Debian slim + xvfb/openbox/xterm/x11vnc/
  pcmanfm/chromium/ffmpeg)
- `entry.sh` - what runs inside the container (desktop + recording)
- `term1.sh`, `term2.sh` - the terminal sessions shown in the video

Run (Docker here is a snap, so the work dir must live under $HOME):

    docker build -t agentid-desktop:latest intent-work/scenario-media/04-desktop-vnc
    docker run --rm -v "$HOME/agentid-media/work:/work" -v "$HOME/agentid-media/out:/out" -p 5900:5900 agentid-desktop:latest bash /work/entry.sh

During the run a VNC server is live on `127.0.0.1:5900` (connect any viewer)
alongside the MP4 written to `/out`.

Perceived and verified with `tools/videoinspect` (`check.mjs --expect
"agentid,DENIED,receipt" --min-frames 2` passes): the OCR timeline reads the
Chromium workflow page, the terminal's DENIED responses with receipt ids,
and the file manager.

Known issue (logged in docs/market/scenarios/ISSUES.md): inside this container
the read-only tool call was denied with a downstream reason while the same
call succeeds on the host; the in-container gate log is clean, so it needs a
dedicated repro.

Honesty: one run of a dev-key demo in a virtual desktop (Xvfb), not the
user's physical screen; OCR approximates human perception. No certification
is claimed.
