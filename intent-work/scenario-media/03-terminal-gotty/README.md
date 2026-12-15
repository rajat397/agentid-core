# 03-terminal-gotty - real terminal, real browser, real recording

A genuine terminal (gotty serves a real PTY as a web terminal) inside a real
headed Chrome window on Xvfb, executing the agentid Git-MCP workflow. Recorded
with ffmpeg x11grab - real pixels, a human can follow it step by step.

- `terminal-workflow.mp4` - 28 s, 1000x720, 12 fps
- `screenshots/at_{8,14,20,26}s.png` - frames from the video
- `record.sh` - reproduces everything (bounded processes, killed by trap)
- `cfg/` - the mandate and tool registry used

Reproduce:

    bash intent-work/scenario-media/03-terminal-gotty/record.sh

Perceived and verified (no human eyes needed): the recording is OCR'd into a
timestamped timeline by `tools/videoinspect` and asserted:

    cd tools/videoinspect
    node ocr.mjs --video ../../intent-work/scenario-media/03-terminal-gotty/terminal-workflow.mp4 --fps 1 --out /tmp/vi
    node check.mjs --timeline /tmp/vi/timeline.json --expect "agentid,git log,error,receipt" --min-frames 2

The perceived transcript shows: the seed commit before, an ALLOWED read with
receipt, a DENIED commit with receipt id ("blocked: action/system ..."), the
unchanged log after, and "receipts: 3 ... denied: 1 ... allowed: 2".

Honesty: OCR approximates what a human sees and misreads glyphs (receipt ids
are partly garbled); the video is one run of a dev-key demo on a virtual X
display (Xvfb), not the user's physical desktop. No certification is claimed.
