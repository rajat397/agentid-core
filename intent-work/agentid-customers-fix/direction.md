# Direction — /customers fix batch

Chosen: rebuild /tmp demo env from scratch (fresh repo seed + v1 mandate + same tools.json), compile with current binary, fresh evidence dir, run demo.sh (AGENTID→current binary only env change), capture via tools/scenariocapture, copy assets to playground/public/media/scenario-01/, frame-first re-extracted at an informative timestamp from the new mp4 and PNG-read. Amend copy/tests/DESIGN/LIMITATIONS to the verbatim log reason + new ids/seed/date.
Rejected: reusing v0.4.0 recording (founder explicitly approved current-binary re-record); faking ids/reason without a log (forbidden by brief).

Acceptance:
1. session.log commit DENIED with current reason verbatim; new ids + seed extracted from that log.
2. playground media = new capture (hashes recorded); frame-first PNG read = informative session text visible.
3. Old reason string absent from customers page+test; new reason at S1 rows, S3 frame, transcript.
4. P2 alts match read PNGs; P3 (a)-(e) done with greps; DESIGN+LImitations record deviation + mv note.
5. Verify: sync both OUTs, npm test, typecheck, claims, ux guards, CTA exit1 quoted, screenshots 1440/390 + fence SVG + reduced-motion read, media serve 200s. No commit/push.
