# Research plan — /customers hero film (agenttape)

Limiting factor: whether agenttape can mechanically record a staged
display-replay page (clicks reveal recorded data) with narration +
captions + a checkable manifest. If the mechanics fail after genuine
attempts, STOP and report — do not ship another toy replay.

| ID | Question | Derived keywords | Status |
|---|---|---|---|
| R1 | agenttape doctor: node/ffmpeg/chromium/kokoro/tesseract present? | agenttape doctor, playwright-core chromium, kokoro-js | done — ok:true, chromium-1259, kokoro+tesseract importable, no install needed |
| R2 | Action JSON format + record/check flags | record.mjs op goto/scrollTo/click/wait, --captions --verify --viewport, check exit codes 0/1/3 | done — read AGENTS.md, LEARNINGS head, record.mjs dispatch, check.mjs |
| R3 | Real receipt JSON for the download button | /tmp/opencode/gitdemo/evidence-run-3call/receipts.jsonl, denied rcp_1ca02e49… | done — present (5 lines); denied receipt extracted verbatim into stage page |
| R4 | Mandate agent identity on stage card | scenario bundle agent_id vs quickstart-agent | done — bundle + receipts say repo-researcher; brief parenthetical (quickstart-agent) conflicts, recorded value used, deviation logged |
| R5 | Smoke record (--no-narration) before narrated run | frame extraction, click reveal, download click | pending |
| R6 | Narrated record + captions + agenttape check verdict | kokoro TTS, OCR verify marks, manifest sidecar + embedded | pending |
