# Findings — /customers hero film

- agenttape doctor (2027-01-02 local): `ok:true`, chromium-1259 present,
  kokoro + tesseract importable, ffmpeg 4.4.2. No install in ~/agenttape
  needed (node_modules + Playwright chromium already present).
- Action format is `{"op": ...}` (examples/flow-page.json + record.mjs
  switch). Narration holds are sized to speech automatically (pace
  narration-v1 default). `--captions` writes .srt/.vtt beside the mp4;
  manifest sidecar `<out>.agenttape.json` is written and also embedded
  in the mp4. `check` exit codes: 0 verified, 1 failed, 3 unchecked.
- Receipts source present: /tmp/opencode/gitdemo/evidence-run-3call/
  receipts.jsonl (5 lines). Denied receipt rcp_1ca02e4968c73bac42c5…
  (git.repo.commit, reason_code denied_no_matching_permission,
  issued 2027-01-01T21:08:21Z, actor repo-researcher) — embedded
  verbatim into stage.html for the download button.
- CONFLICT: brief parenthetical says agent `quickstart-agent`; the
  scenario bundle (/tmp/opencode/gitdemo/cfg/bundle/bundle.json
  agent_id) and every receipt actor say `repo-researcher`.
  `quickstart-agent` is the separate quickstart bundle agent
  (internal/agentid/quickstart.go). Stage card + narration use the
  recorded `repo-researcher`; the discrepancy is logged as a deviation.
- Verify scoring (src/verify.mjs): narration digit groups must appear
  in OCR digits, ≥60% of soft words must appear on screen. Stage copy
  therefore repeats the narration anchor words (recorded, denied,
  verbatim, prints VERIFIED/UNVERIFIED, seed d132505) at large sizes.
