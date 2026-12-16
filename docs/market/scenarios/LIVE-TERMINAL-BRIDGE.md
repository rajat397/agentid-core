# Live terminal bridge - design record

**Goal:** give the agent a real, visible terminal on the user's physical desktop
(outside the opencode TUI) that it can open, drive, and record.

**Status:** working 2026-12-17. Recorded proof: `intent-work/scenario-media/06-live-terminal/live-typed.mp4`
(commands typed character by character into the window, captured from the physical display).

## Final successful approach

    tmux session (agent drives it with `tmux send-keys`)
      -> gotty (web terminal over HTTP, /tmp/opencode/gopath/bin/gotty)
      -> real Chrome window on :0 (must force X11: --ozone-platform=x11)
      -> ffmpeg x11grab of the window region (:0.0+80,80, 1000x700)

Script: `tools/live-terminal.sh` (starts tmux + gotty, opens the window, optional --record).
Drive it: `tmux send-keys -t agentid-live 'ls -la' Enter`.

Verified:
- `xwininfo -root -tree` shows `tmux@<host> - Google Chrome` at 1000x700+80+80.
- Recorded region is real content (`signalstats YAVG=16.0 YMAX=237`), not black.
- Typed commands executed and their output appeared (`hello from a real terminal`).

## Approaches tried, and the failures hit

1. **gnome-terminal directly on :0** - no window ever mapped. The session is Wayland
   (XDG_SESSION_TYPE=wayland); gnome-terminal is a Wayland client, so X11 tools cannot see it.
2. **dbus-run-session gnome-terminal under Xvfb** - DBus started, still no window.
3. **Other terminal emulators** (xterm, urxvt, foot, kgx, gnome-console) - none installed, and
   there is no passwordless sudo to install them.
4. **Container xterm on the host's Xvfb display** - failed silently: Docker here is a snap, so
   bind mounts of /tmp paths (including /tmp/.X11-unix) come up empty; the container cannot see
   the host X socket. (The self-contained container desktop works for virtual-desktop videos,
   not for driving the physical screen.)
5. **Chrome headed on :0 without flags** - no X11 window found. With `--ozone-platform=x11`
   it maps a real window (this is the version used).
6. **`pkill -f <pattern>` matching the agent's own shell** - the command line contains the
   pattern, so pkill killed the shell running it and the tool call hung. Lesson: kill by
   stored PIDs or filter `pgrep` results by `/proc/<pid>/comm`.
7. **tmux driver typed into the wrong session** - the driver created its own detached session
   named `demo` while the xterm displayed the default session; nothing appeared on screen.
   Lesson: one explicitly named session shared by the viewer and the driver.
8. **Fixed sleeps for slow steps** - the install took far longer than the sleep, so later steps
   fell outside the recording. Lesson: wait for visible terminal text (`tmux capture-pane`),
   and stop recording when the driver finishes rather than at a fixed length.

## Expansion 2026-12-17 - a real recorder driven from the live terminal

Done through the bridge (tmux send-keys into the window, not from the TUI):

- `asciinema` (via `uvx`) recorded a scripted session to `session.cast`.
- `agg` (GitHub release) rendered the cast to a 4-frame GIF (1021x694);
  OCR of the GIF reads the recorded content ("hello from a recorded terminal",
  "step 1", "step 2"). Artifacts: `intent-work/scenario-media/07-recorder-tool/`.

Failures hit while doing it:

- `agg` GNU/Linux build requires `GLIBC_2.38`, which this host does not have
  (`/lib/x86_64-linux-gnu/libc.so.6: version GLIBC_2.38 not found`). The static
  `agg-x86_64-unknown-linux-musl` build works.
- `gh release download` has no `--clobber` flag (an earlier version accepted
  it); use `--dir` and rename afterwards.
- A "wait until the output appears" loop matched the *typed command* itself
  (`session.gif` in the command line) before agg had produced anything, so a
  check can race: poll the artifact file, not the pane text.

## MP4 output

`agg` only emits GIF (it is an asciinema GIF generator), so MP4 is a transcode:
`agg --font-size 20 session.cast session.gif && ffmpeg -i session.gif -pix_fmt yuv420p session.mp4`.
A second demo cast (mandate display, a capped refund, a blocked line, a receipt line)
was recorded through the bridge and produced `session2.cast/.gif/.mp4`
(7 s, 7 frames, 1288x1484); OCR of the MP4 reads the terminal text.

A third cast (`session3.*`, 21.7 s, 509 frames) fixes two readability issues:
commands are **typed character by character** (the demo prints each byte with a
40 ms delay into the recorded PTY, so they appear in real time instead of
pre-existing on screen), and there is **2 s of quiet at the start and end**
(`sleep 2` around the demo; `agg --idle-time-limit 2` keeps it). The commands are
typed by a script, not a human - a synthetic typist, stated as such.

## Limitations

- The window is a Chrome (XWayland) window, not a native Wayland terminal; capture is of the
  window region on :0, so it is a real recording of the physical screen area.
- Driving is tmux `send-keys`; there is no per-keystroke acknowledgement beyond
  `tmux capture-pane` inspection.
- No root: tools are placed in ~/.local/bin or /tmp/opencode/bin and may not survive reboot.

## Next expansions

- Multi-pane tmux layouts (gate + receipts + shell) driven in one window.
- Automatic `capture-pane` assertions per step (typed text -> expected output).
- Recording a full agentid scenario this way instead of the container desktop.
