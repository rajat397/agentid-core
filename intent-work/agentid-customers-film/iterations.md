# Iterations — /customers hero film

## Pass 0 — intent + doctor (limiting factor first)
- agenttape doctor: ok:true (node v22.23.0, ffmpeg 4.4.2, chromium-1259,
  kokoro + tesseract importable, 1 GB free disk reported). No install needed.
- Brief conflict found: mandate agent `quickstart-agent` (brief) vs
  `repo-researcher` (scenario bundle.json agent_id + every receipt actor).
  Recorded value used; deviation in playground/DESIGN.md.

## Pass 1 — smoke record (--no-narration)
- Exit 0, smoke.mp4 240,073 bytes, 10.44s. Frames at 1/3/5/7s read:
  mandate card, DENIED reveal + repo-unchanged card, verify pair +
  download heading all render/click correctly. Mechanics proven before TTS.

## Pass 2 — narrated record (--captions --verify, 1280x720)
- Exit 0. Engine kokoro, voice af_heart, coverage 0.781, dropped [].
- Record-time OCR verify: 8/8 marks pass (hard tokens incl. 132505 and
  denied-id digit groups matched on screen).
- voiceQuality warnings (stderr, quoted): "rate 81 wpm outside 130-180;
  silence 0.219 outside 0.08-0.18" (hex ids/reason spoken letter-wise
  inflate syllable count; not gated).
- agenttape check on film.agenttape.json, verbatim verdict:
  {"contract": 1, "ok": true, "command": "check", "pass": true,
   "hash": "pass", "problems": [], "marks": [8 × {"status": "pass"}]}
  CHECK_EXIT:0 (independent re-derivation: sha256 + duration + OCR).

## Pass 3 — poster + tail finding
- ffprobe: h264+aac, 1280x720, duration 105.76s, 2,028,449 bytes.
  Last narration ends 87.8s; frames at 90/100/105s and last frame are
  solid #ff00ff (agenttape magenta sync-flash tail ~88–105.76s).
- Poster therefore taken at 87s (last content frame: verify pair +
  download heading), NOT the literal last frame. Film shipped
  untrimmed so manifest hash/check stay valid for the shipped bytes;
  trim decision deferred to publish review (DESIGN.md + LIMITATIONS.md).
- Hashes: film.mp4 ea0f94c6e1dbfc6e7e143c67adb0373c5ea2ba190bfe4c4e661012cdb6fa5972;
  film.vtt 3f810853d64c642b16120ece9cd2f733c152137fbd07fd9a1d31c1c9c48085a2;
  film-poster.png db6c53d7fa0c3ceb4dc30da8748a1bcfe63695bd6a285447e5e3e063d4d988fd.

## Pass 4 — hero swap (TDD)
- RED: customers.test.ts updated first → 5 failed / 12 passed, exit 1
  (meta=sub, H1, figcaption, video attrs, footer poster pins).
- GREEN after implementation: customers 17/17 exit 0; full suite
  34/34 exit 0; typecheck exit 0.

## Pass 5 — gates, sync, build, screenshots
- Sync both OUTs (/tmp): exit 0; customers OUT byte-identical to source
  (captures unaffected); tech OUT diff only per-run pane receipt id +
  timings (16 diff lines), sources untouched.
- claims: ALL CLAIMS GATES PASSED exit 0. ux guards: passed exit 0.
  CTA script: PASS exit 0. impeccable detect (file): 0 anti-patterns,
  exit 0, 7 advisories (pre-existing numbered-labels + em-dash).
- Build exit 0; dist/customers/index.html replay.mp4 refs = 0, film
  refs ×1 each, new H1 present.
- Serve (python http.server on dist): 200 customers/ (36,631B),
  200 film.mp4 (2,028,449B), 200 film.vtt (1,072B), 200 film-poster.png
  (167,467B).
- Screenshots read: 1440 (new H1 4-line wrap, source note beneath,
  poster+chip+caption visible, proof ids correct) and 390 (stacked,
  no clip, poster entering below fold). Poster PNG read directly.

## Pass 6 — magenta-tail re-record (2027-01-02)
- Probe of shipped film (signalstats UAVG>150 clusters): start flash
  0.48-0.96s; end flash 88.12-105.72s (17.60s); frames at 90/95/100/105s
  UAVG=202 (solid #ff00ff); last narration ends 87.81s; duration 105.76s.
- record.mjs mechanics: flashEnd (266-270) adds div, sleeps FLASH_MS=500,
  returns wall start, never removes div; video.path()+context.close()
  (439-442) then run with magenta still displayed -> tail = finalize
  time. No --stop/end option exists (options: headless/viewport/
  no-narration/tts/voice/speed/pace/captions/verify/dry-run/serve/strict-voice).
- Stage RECEIPT dict-equals receipts.jsonl denied line (rcp_1ca02e49...,
  denied_no_matching_permission) - same data confirmed; no stage change needed.
- Isolating tail length: /tmp smoke records next (minimal vs full actions).
- Isolation smokes (/tmp, --no-narration, 1280x720): minimal headed
  tail (flash-start->EOF) 2.00s; full actions headed 2.60s; full
  actions --headless 2.00s. Original 17.6s was a finalize-time outlier
  under load (load 4.9-6.9 during probes), not a content wait.
- Narrated re-record attempt 1 (--headless --captions --verify):
  exit 0, 8/8 OCR pass, clip durations identical to original run,
  coverage 0.92, dropped []. Duration 89.76s; end flash
  87.76-89.72s (magenta 1.96s, flash-to-EOF 2.00s); last narration
  ends 87.447s -> total = narration end + 2.31s. Attempt 2 measured
  the same floor (89.92s, flash 87.92-89.88, magenta 1.96s,
  +2.32s) - deterministic: 500ms intentional flash + ~1.46s
  finalize in-video, plus recorder's hardcoded +300ms hold pad
  (record.mjs:318) before flashEnd. No supported option removes
  the pad or the finalize tail; --speed only retimes speech.
  Attempt 1 shipped (both attempts genuine full re-records; no trim).
- Shipped (playground/public/media/scenario-01/): film.mp4 89.76s,
  2,028,098B, sha256 327832cca9c847d3a07d013ef24a11198ec886aae550599477f3da2f5a9bcad8;
  film.vtt 1,072B sha256 341f4218397b3df927d41c41c67500e4f91b7634e3f23af691f9efad4dd916af;
  film-poster.png (frame @87.5s, last content frame) 166,953B sha256
  06b8f6fab324fac4f635ff8dc42f0dc099f9acf87a3befb40a56b9c2f8890adf
  (equals fresh extract of shipped film @87.5s). Sidecar manifest
  copied to intent-work/ with ONLY locator fields (video.path,
  captions paths) repointed at shipped/intent copies - hash,
  duration, marks untouched (disclosed here).
- Frames read (shipped bytes): 85s + 87.5s content (verify pair +
  download heading); 88.5s/89.5s solid #ff00ff (flash began 87.76s,
  so magenta exposure is the final 1.96s only).
- agenttape check (sidecar) verbatim: {"contract": 1, "ok": true,
  "command": "check", "pass": true, "hash": "pass", "problems": [],
  "marks": [8 x {"status": "pass"}]} exit 0. Bare-mp4 embedded
  check also exit 0 (hash unchecked by design).
- Gates: playground test 34/34 exit 0; typecheck exit 0; build
  exit 0; check-claims ALL CLAIMS GATES PASSED exit 0; CTA PASS
  exit 0; ux guards exit 0; limitations exit 0; impeccable detect
  exit 0 (7 pre-existing advisories). Serve dist: 200 customers/
  (36,631B), film.mp4 (2,028,098B), film.vtt (1,072B), poster
  (166,953B). Screenshots read: 1440 (poster in hero, controls
  0:00/1:29, figcaption) + 390 (stacked, no clip) + poster PNG.
- Figcaption unchanged: film made 2027-01-02 (same date as
  re-record). DESIGN.md/LIMITATIONS.md specs updated. NO commit/push.
