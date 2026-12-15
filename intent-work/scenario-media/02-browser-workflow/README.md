# 02-browser-workflow - real recorded screen

A real Chrome window (headed, on an Xvfb virtual X display) executing a live
gated workflow against a real `agentid mcp-serve` gate through a same-origin
bridge (`tools/scenariobridge`). Recorded with ffmpeg x11grab - real pixels of
a real browser window, not a rendered replay.

- `workflow.mp4` - 20 s, 920x620, 15 fps recording of the Chrome window
- `screenshots/at_{3,8,13,18}s.png` - frames extracted from the video
- `workflow.html` - the page: a terminal panel that issues real JSON-RPC
  tools/call requests and prints the gate's real responses
- `record.sh` - reproduces everything (bounded processes, all killed on exit)

Reproduce:

    bash intent-work/scenario-media/02-browser-workflow/record.sh

Content verified independently of the pixels by dumping the rendered DOM:
the read tool is ALLOWED with a receipt id, the over-cap purchase is DENIED
("stage=side_effect requires approval"), and an unknown tool is DENIED.

Honesty: this is a recording of a virtual X display (Xvfb), not the user's
physical desktop, and it shows one run of a dev-key demo - no certification
is claimed and no guarantee is made.
