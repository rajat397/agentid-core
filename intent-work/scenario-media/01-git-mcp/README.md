# 01-git-mcp - capture artifacts

Recorded 2027-01-01T21:09:16Z by `tools/scenariocapture`.

- `session.log`: raw PTY transcript (ANSI included)
- `timing.log`: per-chunk timing from script(1)
- `replay.html`: terminal replay (?t=SECONDS reveals lines up to that time)
- `replay.mp4`: encoded replay (34 frames at 4 fps, 1280x720)
- `screenshots/`: first/middle/last frames

Reproduce:

    go run ./tools/scenariocapture -name 01-git-mcp -script intent-work/scenario-media/01-git-mcp/demo.sh

Honesty: this is a rendered replay of the real recorded terminal session, not a
literal desktop screen capture (no GUI window can be created in this
environment). It shows what the run printed; no certification is claimed and
no guarantee is made.
