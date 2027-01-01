# Direction — /customers hero film

Chosen: stage page (self-contained, dark #121A1F tokens) as a display
replay of the recorded Scenario-01 run — buttons reveal recorded
cards, download emits the real denied receipt JSON from
evidence-run-3call. Page and narration say "recorded run / not live
execution" explicitly. Film at 1280x720 (matches prior replay size),
narrated, --captions --verify, then `agenttape check` quoted verbatim.

Rejected: (a) live gate execution on camera — out of scope, the brief
asks for display triggers over recorded data; (b) keeping the toy
renderer replay — founder decision replaces it; (c) quickstart-agent
label on the mandate card — contradicted by bundle + receipts.

Acceptance criteria:
1. film.mp4 + film.vtt + film-poster.png in playground/public/media/scenario-01/ with ffprobe specs + hashes recorded.
2. agenttape check verdict quoted verbatim (pass/fail/unchecked as-is).
3. Hero H1/source-note/sub swapped per founder copy; film refs in page; replay.mp4 refs = 0; fallback+transcript+synthetic labels unchanged.
4. Tests pin new copy (incl. h1 NOT old line, scoped to <h1>); full playground suite + typecheck green.
5. claims + ux guards + CTA script green; sync both OUTs (captures unaffected); build+serve 200s (page, film.mp4/vtt/poster); screenshots 1440/390 read; poster PNG read.
6. DESIGN.md deviation + LIMITATIONS clause recorded. No commit/push.
