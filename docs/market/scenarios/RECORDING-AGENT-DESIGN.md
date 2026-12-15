# Recording and perception agent - architecture

**Status:** design v0.1 · 2026-12-16 · implementation started the same day
**Problem:** produce human-followable, real recorded workflow videos for agentid
scenarios, and let the agent *perceive* those videos well enough to test and improve
them without human eyes.
**Constraint:** no root (no apt), no ability to see images natively, zero external
dependencies in the product core (tooling may use npm/Go installs).

---

## 1. Context

A recording is only useful if (a) it shows a real surface executing a real workflow and
(b) someone can verify what it shows. The agent cannot watch pixels, so the loop needs a
perception layer that turns a video into text a human would recognize, plus a ground-truth
channel where the surface is HTML we control.

Prior art surveyed 2026-12-16 (web research): `vidtrace` (Go: frames → OCR → timeline.json
as the agent-facing contract), `screenscribe` (STT → LLM → VLM report), and
`screen-recorder-analyzer` (Whisper + Tesseract on keyframes). Common pipeline:
**frames → per-frame text → timestamped timeline → assertions**. That is the wedge we
adopt; we add a DOM ground-truth channel because our browser surface is ours.

## 2. Layers

```
          real surfaces                     recording                    perception                    evaluation
+-------------------------------+   +-----------------------+   +-------------------------+   +----------------------+
| Xvfb virtual X display        |   | ffmpeg x11grab of the |   | ffmpeg frame sampling   |   | timeline assertions  |
| headed Chrome (real window)   |-->| Chrome window region  |-->| OCR (tesseract.js/WASM)  |-->| order, timing,       |
| gotty terminal over HTTP      |   | -> MP4 + metadata     |   | + DOM snapshots         |   | persistence, diff   |
| agentid gate + bridge         |   |                       |   | -> timeline.json        |   | -> pass/fail, retry  |
+-------------------------------+   +-----------------------+   +-------------------------+   +----------------------+
```

1. **Stage layer.** `Xvfb :99` provides a real X server. Headed Chrome opens a real window
   (verified: this works; terminal-emulator windows do not). Terminal access comes from
   `gotty`, which serves a real PTY-backed terminal as a web page, so "terminal + headed
   Chrome" are both real and recordable. `tools/scenariobridge` proxies API calls to the
   local agentid gate on the same origin.
2. **Recording layer.** `ffmpeg -f x11grab` records the Chrome window region to MP4. Every
   process is bounded and killed by trap. Artifacts: `workflow.mp4`, screenshots, a
   `README.md` naming the exact commands.
3. **Perception layer.** Frames are extracted at a fixed rate; each frame is OCR'd with
   `tesseract.js` (npm, WASM - no root). The result is a timeline (timestamp → text) and a
   stitched transcript. For browser-rendered content the DOM text at each step is also
   captured (ground truth) so OCR errors are detectable.
4. **Evaluation layer.** Assertions run over the timeline:
   - **presence/order**: expected markers appear, in the expected order;
   - **timing**: a marker appears after the action that caused it;
   - **persistence**: a marker stays readable for at least N frames (a human could read it);
   - **motion**: consecutive frames differ (it is a video, not a still);
   - **round-trip**: OCR text agrees with DOM ground truth where both exist.
   A failed assertion is a failed recording; the agent re-records with adjusted timing,
   font size, window geometry or scroll.

## 3. Interfaces

- `tools/videoinspect/ocr.mjs --video FILE --fps N --out DIR` → `timeline.json`
  (`[{t, frame, text}]`), `transcript.txt`.
- `tools/videoinspect/check.mjs --timeline DIR/timeline.json --expect "A,B" [--min-frames N]`
  → exit 0 pass, 1 fail with the perceived timeline printed.
- Recording script per scenario: `intent-work/scenario-media/<name>/record.sh`.

## 4. Failure modes and handling

| Failure | Handling |
|---|---|
| Chrome does not map its window | Retry with `--ozone-platform=x11`; fail loudly with the xwininfo tree |
| Terminal emulator cannot open | Use gotty (terminal in the browser) - the shipped path |
| OCR misreads glyphs | DOM ground truth cross-check; larger font, higher resolution, slower pacing |
| Frame is blank (loading) | Warm-up before recording starts; motion assertion catches a still video |
| Disk/process leak | All PIDs trapped and killed; bounded `-t` recording |

## 5. What this proves and does not

Proves: the recorded video shows a real surface running a real workflow, and its text
content matches what the workflow was supposed to print, within OCR tolerance.
Does not prove: pixel-perfect visual quality or that a human finds it pleasant; OCR is an
approximation of human perception and is stated as such. No certification is claimed.

## 6. Testable wedge

The `check.mjs` assertion suite over `timeline.json` is the wedge: a recording agent can
run it in a loop and improve the recording until the assertions pass, without human eyes.
