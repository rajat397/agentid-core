## Current task (2027-01-02) — AgntID presentation reskin main+proof (NO commit/push)
- Task: rebuild playground/index.html + playground/proof/index.html in exact agntid.ai presentation system (tokens/fonts/hero pattern from brief, verified in /tmp/opencode/agntid-ref CSS); content/claims/captures unchanged; scope via body[data-theme="agnt"] appended CSS layer + per-page local @font-face (fonts/ main, ../fonts/ proof); main hero restructured (mint "scoped authority,", attribute line, pill CTAs, formula pills, principle-cards row); proof hero mint "AgentID denies", film/layout kept. Tests: RED pins first (font-face, agn classes, normalised H1 spans), keep all capture/claim pins. Record: DESIGN.md subsection + LIMITATIONS bullet. Artifacts: intent-work/agentid-agnt-reskin/. Decisions: CSS token remap not replacement (old :root stays for guard script + other pages); proof keeps split hero (film). Next: RED → implement → sync OUTs/test/typecheck/claims/ux/CTA/impeccable/build/serve/screenshots. Resume: see DONE line when appended.

## Current task (2027-01-02) — rename /customers/ → /proof/ (NO commit/push)
- Task: git mv playground/customers/index.html → playground/proof/index.html + stub at playground/public/customers/index.html (canonical/meta-refresh/script → /agentid-core/proof/, title "Moved — AgentID Proof"); content unchanged except route/canonical/title-labels (title "AgentID proof — recorded runs, receipts, limits"); vite PLAYGROUND_PROOF, sync PROOF_OUT, pages.yml, CTA default, all inbound links/labels, tests renamed customers.test.ts→proof.test.ts, DESIGN/LIMITATIONS record. Decisions: rename test file (not keep); keep check-customers-cta.sh filename; twitter url/title mirror og. Next: RED tests → move/update → verify (grep/test/typecheck/claims/ux/CTA/build/serve/screenshots/impeccable). Artifacts: /home/rajat/intent-work/agentid-proof-rename/. Resume: route renamed to /proof/ (see DONE line when appended).
- DONE 2027-01-02 (uncommitted, NO commit/push): main+proof reskinned in exact AgntID presentation system via scoped body[data-theme="agnt"] token-remap layer + per-page local @font-face (main fonts/, proof ../fonts/, Google Fonts removed on those pages only); main hero restructured (centered dot-grid, mint "scoped authority,", mono attribute line, pill CTAs #try/#proof, formula pills, principle-cards row under hero, install capture + receipt pane retained); proof hero mint "AgentID denies" with film/layout kept; both SVGs recolored to token hexes; DESIGN.md subsection + LIMITATIONS bullet recorded. Verify: RED 6-pin failure → GREEN tests 109/109; typecheck exit0; sync both OUTs exit0 QS identical tracked captures untouched; claims ALL PASS R1-R9; ux guards PASS; CTA PASS source+dist; build exit0 serve 200s; impeccable detect exit2 solely [overused-font] Inter/Space Grotesk (brief-mandated faces, recorded override; line-length + nested-cards findings fixed); screenshots 1440/768/390 + tall/full/envelope/reduced read clean vs /tmp/opencode/agntid-ref/home-1440.png. Pending: adversarial confirmation (parent dispatch); fonts untracked (playground/public/fonts/) for parent to add at publish. Artifacts: intent-work/agentid-agnt-reskin/. Resume: parent reviews diff, commits when ready; reskin scoped to main+proof, other pages unchanged.
- DONE 2027-01-02 (uncommitted, NO commit/push; renames staged R, other edits unstaged, stub untracked): page+test git mv'd, stub created, vite/sync/pages/CTA envs renamed (PLAYGROUND_PROOF/_PROOF_OUT), all inbound hrefs+labels updated. Verify: spec grep customers/ exit1 zero hits; sync temp OUTs exit0 hashes identical QS x3 equal; npm test 106/106; typecheck exit0; claims staged PASS R1-R9 (then unstaged, renames re-staged); ux PASS; CTA default+dist/proof+compare PASS; env build + plain build exit0; serve /proof/ 200, /customers/ 200 stub title Moved, media 200; screenshots proof 1440/390 read clean, stub screenshot shows redirect landing on proof (stub body curl-verified); impeccable file exit0 0 anti-patterns + URL exit0 (advisories only). Pending: adversarial confirmation (parent dispatch). Resume: parent reviews diff (git diff HEAD -M), commits when ready; route renamed /customers/ → /proof/ with stub redirect, content unchanged except head/labels.

## Current task (2027-01-02) — compare factory pages 2–4 (NO commit/push)
- Task: build agentid-vs-policy-engines / agentid-vs-diy-hooks / agentid-vs-vaults from /home/rajat/intent-work/agentid-compare-factory/SPECS.md verbatim, mirror pilot DOM, vite env inputs, compare.test pins, sibling footer links (pilot footer allowed link-list only), DESIGN factory subsection + LIMITATIONS bullet. Decisions: omit Other-options (no spec copy); sibling labels AgentID vs IAM/policy engines/DIY hooks/vaults href ../<slug>/ in footer Product col; env PLAYGROUND_COMPARE_POLICY/_DIY/_VAULTS keys comparePolicy/compareDiy/compareVaults.
- DONE 2027-01-02 (uncommitted, unstaged after transient claims staging): 3 pages + vite inputs + pilot footer links + compare.test factory pins (pilot intact) + DESIGN factory subsection + LIMITATIONS bullet. Verify: sync both OUTs exit0 hashes identical; npm test 73/73; typecheck exit0; claims staged PASS (R1–R9, then unstaged); ux guards PASS; CTA PASS (customers + ×4 compare); build exit0 dist 4 compare entries; serve 200 /, ×4 compare, /customers/; screenshots 1440/390 ×3 read clean; impeccable file+URL exit0 each. Registry R13 + validate PASS. Pending: adversarial confirmation. Artifacts: intent-work/agentid-compare-factory/. Resume: parent reviews diff, commits when ready (no commit/push by this task); pages.yml untouched (defaults build all entries).

## Current task (2027-01-02) — /customers film magenta-tail RE-RECORD (NO commit/push)
- Task: fix 17.6s magenta tail (flash 88.12-105.72s, narration ends 87.81s, dur 105.76s) by re-recording, NOT trimming (trim breaks manifest hash/check). Same stage/narration/data (rcp_4542012a/rcp_b2882de3/rcp_1ca02e49, denied_no_matching_permission, seed d132505).
- Mechanics (record.mjs read): flashEnd() adds magenta div, sleeps 500ms, NEVER removes it; then page.video().path()+context.close() run with magenta on screen. Tail length = close/finalize time under load (load ~4.9 at probe).
- DONE 2027-01-02 (uncommitted): re-recorded headless (same stage/actions/narration, no trim). New film 89.76s sha256 327832cc...; end flash 87.76-89.72s (magenta 1.96s <=2s), total=narration end+2.31s (recorder fixed +300ms pre-flash pad; attempt 2 same floor +2.32s). Check pass/hash pass 8/8 exit0. Assets swapped (mp4/vtt/poster@87.5s), DESIGN+LIMITATIONS updated, figcaption date unchanged (2027-01-02). Verify: test 34/34, typecheck/build/claims/CTA/ux/limitations/impeccable exit0, serve 200s, screenshots 1440/390 read. Pending: adversarial confirmation. Artifacts: intent-work/agentid-customers-film/ Pass 6.

# PROGRAM STATE — agentid-core
## Current task (2027-01-02) — /customers fix batch: RE-RECORD on current binary + amend reason (NO commit/push)
- Founder-approved deviation: re-record scenario-01 on current HEAD binary (not v0.4.0), amend denial reason to current verbatim string everywhere on /customers; record in DESIGN.md + LIMITATIONS only (docs/market/** excluded).
- Limiting factor found: legacy mandate rejected (`schema_version is required (agentid-mandate/v1); legacy mandates are import-only (P1-R14)`) — adapt /tmp demo env mandate/tools to v1, keep 3-call sequence.
- DONE 2027-01-02 (uncommitted, NO commit/push): re-recorded 2027-01-01T21:09:16Z on current binary (rebuild byte-identical sha256 28c741ea…; session.log commit DENIED `blocked: denied_no_matching_permission`, ids rcp_4542012a/rcp_b2882de3/rcp_1ca02e49, seed d132505); assets in playground/public/media/scenario-01/. Amended S1/S3/test pins, P2 frame alts, P3 (a)-(e); deviation in DESIGN.md + LIMITATIONS only. Verify: sync both OUTs, test 34/34, typecheck/claims/ux PASS, CTA exit1 by design, build+serve 200s, screenshots 1440/390+fence+reduced-motion read, impeccable exit0. Pending: adversarial confirmation + founder PARTNER_EMAIL_TBD address (B-2) at publish. Artifacts: intent-work/agentid-customers-fix/.

## /customers page build (2027-01-02, superseded by fix batch above; NO commit/push; parent publishes after founder partner email)
- Spec: /home/rajat/intent-work/agentid-customers/BUILD-SPEC.md. BUILD COMPLETE pending adversarial confirmation: G-MEDIA-1 re-recorded (v0.4.0 binary; ids rcp_92d68ce9/rcp_c69dcadb/rcp_96fe329a, seed 1e21ccc); S5 all 3 cards kept; customers.test.ts 17 pins GREEN (34/34 suite), sync A1 equal, build/serve A2/A3 200s, claims+ux+typecheck green, impeccable 0 failures; A5 CTA exits 1 by design (PARTNER_EMAIL_TBD, blocker B-2 founder email).
- Resume: parent swaps PARTNER_EMAIL_TBD→address in publish commit, then deploy. Artifacts: /home/rajat/intent-work/agentid-customers/{S5-VERIFICATION.md,iterations.md}.


Updated: 2026-12-27 (real-world gaps programme; historical sections below retained as record — later checkpoints supersede earlier "Current task" headers)

> Canonical cross-repo program state lives in `/home/rajat/agent-identity/docs/PROGRAM-STATE.md`. This file retains the historical UI/UX task record below.

## Current task (ideal-state implementation, 2026-12-25) — historical, superseded by checkpoints below
- Task: exhaustive implementation of every point from the ideal-state vision/design docs (`docs/ideal-state/`), one point at a time, TDD-first + Ponytail. Tracker: `docs/ideal-state/IMPLEMENTATION.md`. Operator rule (2026-12-25): no feasible design feature may be skipped — implement and falsifier-test everything implementable with available code/tooling before declaring a point done; only deployment-evidence items (with all code-verifiable parts built) or user-approved deferrals may remain open, tracked in `DEFERRED.md`. Session length is never a reason to skip.
- Completed: P1-P3 slices; P4-A, P4-B, P4-C, and P4-D (uniform live-status contract across gate/broker/approval, version required in stateless/archived status verification, authenticated HTTP `/status/push` transport); P4-A/B/C (fixes all 13 P4-A/B adversarial findings: pinned `lifecycle_trusted_keys` for enabling transitions/loader/compile, break-glass re-verification + fail-closed state, authenticated dual-control distinctness, reload status-pin copy, separate `mandate_issued_at` recert anchor, MCP `Effect` stamp, break-glass role/TTL/receipt obligations, write-stage recert gating, offline status report corrections, unbounded `RevocationBound` sentinel, `agentid lifecycle` operator CLI, recert decision semantics, extra falsifier tests).
- Incident record (2026-12-26): an early version of `TestP8DoctorAgentHomeUnresolvedFails` wrote a fixture `.aws/credentials` file into the developer machine's real `$HOME` before HOME isolation was added; the current file there contains only the test fixture content ("x"). Operator action required outside the repo: verify whether real credentials were present and rotate/restore if so. The test now uses `t.Setenv("HOME", t.TempDir())` and cannot recur.
- Open: P11-P21 not started. P10-A implemented the canonical envelope model, executing-stage re-digest, wire-schema pinning, unified reserved scan, and verifier recompute; R04 partial (direct-Act + wrap child-forward outside gate derivation). P9-A implemented canonical bound leases (envelope/session binding, TTL clamps), lease-before-consume ordering with not_executed release semantics, fallback policy, secret redaction, and lease evidence in receipts; R04/R11 partial, D-17/D-18/D-19 tracked. P8-B implemented the code-feasible remainders (trusted digest content, mandatory shadow expiry + trial records, AgentUID/key writability, credential checklist, evidence-file digests); only deployment-evidence items remain (D-15/D-16). P4, P5 and P6 are done. P7-A implemented (envelope-derived request context, mandate-head binding, atomic single-use consumption, role checks where the mandate names a role + trusted checks on all branches, dual control, signed rejection receipts, dedup + paging metrics). P8-A implemented (coverage predicate + generated grades, doctor coverage, startup integrity refusals NB-E003/E004/E005, receipt policy digest, wrap env scrub, shadow bounds + expiry).
- Adversarial review of P4-C (commit 9d65a7e) found 1 P1 + 2 P2 + 4 P3 follow-ups (reload status-pin TOCTOU, kill-switch key-material distinctness, missing-stage bypass, docs wording, weak tests, empty break-glass role, stale pointer). All 7 were fixed in c3c916b; a second pass found 5 more items fixed in 883b9a0; a third pass returned PASS with P3-only residuals fixed in 8bb3dc7 and a final test-strengthening follow-up.
- P4-C was completed after three adversarial passes (final verdict PASS; follow-ups in c3c916b, 883b9a0, 8bb3dc7, d2fa746, 23f97f6). P4-D (d0ccefb, then 50d1356/56e545b/1b83ad6) completed the documented partials: uniform live-status contract across gate/broker/approval, required version on stateless/archived verification, authenticated HTTP push transport; P4-D confirmation returned PASS and P4 is done. P5-A (904bbd8 + 6ae9660/59d87c3/2128cae) implemented role separation; three adversarial passes closed (final verdict PASS). P6-A implemented attested workload identity (stamped method/verified_at, per-hop decision-time verification, trust-domain allowlist, production dev rejection, delegation-bound replay registry with expiry eviction, SPIRE documented default). Next move: adversarial confirmation on P19-A+P20-A batch, then P21 (claim discipline) per spec order; remainders tracked in spec Rev notes.

## Current task
v0.2.0 released and installer-verified (see `docs/reference/funnel-check-evidence.md`); T29 live leg done. This file is a historical UI/UX record — canonical cross-repo state is in `agent-identity/docs/PROGRAM-STATE.md`.

## Assumption ledger (deep-steering)
- KNOWN (source): local clone at `/home/rajat/agentid-core`; GitHub remote `rajat397/agentid-core` (gh CLI). `playground/` is a Vite + TypeScript site deployed to GitHub Pages by `.github/workflows/pages.yml`. Tests: `playground/src/main.test.ts`, `ux-regressions.test.ts`, `journey-model.test.ts`. CSS guard: `scripts/check-ux-regressions.sh`. Working tree has pre-existing uncommitted Go/docs changes; none are UI files and they were not touched.
- Confirmed by operator: three product audiences stay equal; hero proof is the signed decision ledger; claims, capture markers, section anchors and URLs are protected; the investor lens is secondary to product use; repo-grounded evidence only (no invented customers, revenue or metrics).
- ASSUMED: "stunning" means one committed visual world plus a sharper thesis, not a new brand. No new runtime dependencies.
- DEFERRED: pushing/deploying to GitHub Pages (not requested); photography (wrong register for this product).

## Decisions
- Capabilities: `impeccable` (Persuade) primary, `ui-ux-pro-max` for token research, `browser-qa` for verification. `design-taste-frontend` rejected: network-fetching and Critical-Risk flagged, needs explicit consent.
- Method: intent-driven-build artifacts in `intent-work/`; RED→GREEN TDD; real headless Chrome captures at 1440/768/390 plus reduced motion.
- Direction history: audit ledger was promoted then rejected as "not valuable" to an investor; three deep-tech worlds were compared; operator chose **Protocol lanes**.

## Completed
- `PRODUCT.md` captures product truth, three equal audiences and the investor lens.
- Final page in `playground/index.html`: NIST-grounded thesis, defensibility block, honest limits, cold-clone-to-receipt framing, live denial path, and three equal audience routes in the first viewport. Every protected claim, capture marker, anchor and URL is intact.
- Canonical graphite drawing-board world lives in `playground/src/style.css` (single line weight, amber authority, red denial branch, measurement grid). All variant harness files and losing worlds were deleted.
- Six numbered section labels removed; audience sub-labels raised above 11px; lead measures narrowed; `text-wrap: pretty` added.
- Final gates: 21/21 tests pass; `tsc --noEmit`, `vite build`, `check-ux-regressions.sh` pass; `impeccable detect` exit 0 on source and on the running page after fixes.
- Final captures `/tmp/opencode/final-{1440,768,390}.png` and `/tmp/opencode/final-reduced-1440.png` inspected: no blank, clipped or overlapping regions.
- Cache fix: stylesheet link bumped from `?v=8` to `?v=9` after an operator report of a stale UI; server now serves `style.css?v=9` with canonical `--bg: #121A1F`. Hard refresh required once in any browser that cached `v=8`.

## Final review
- Adversarial reviewer returned **SHIP**: all five P2 and three P3 findings verified resolved. Residual documentation drift (stale 19/19 and adapter wording) was cleaned; no UI findings remain.

## Deployed
- Commit `88ae691` (`feat: rebuild playground landing page around protocol lanes`) pushed to `main`.
- First Pages deployment succeeded, but CI's rendered design gate failed on aphoristic cadence in the built HTML. Fixed in commit `7b9de38` (`fix: satisfy rendered design gate on playground`) and pushed.
- Final Pages run `46285334408` succeeded; final CI run `46285334383` succeeded (both jobs, including rendered gate, screenshot smoke and regenerated-artifact gate).
- Live site `https://rajat397.github.io/agentid-core/` verified by fetching HTML/CSS and a headless 1440px screenshot: Protocol-lanes world, qualified NIST thesis, denial CTA, honest-limits band and 9-harnesses wording all present.

## Pending / deferred (not blocking)
- No axe-core WCAG run was available; accessibility evidence is keyboard tests, focus CSS, contrast computation and visual inspection.
- Pre-existing unrelated uncommitted Go/docs work in the local checkout was deliberately left untouched and uncommitted.

## Resume pointers
- Final page: `http://127.0.0.1:5173/` (dev server on port 5173). No variant harness files or shipped `__variant` behavior remain; the string survives only in guard/test text.
- UI source: `playground/index.html`, `playground/src/{style.css,main.ts,journey3d.ts,journey-model.ts}`.
- Regeneration: `scripts/sync-playground-captures.sh` (capture markers in `index.html`).
- Verification commands: `npm --prefix playground run typecheck`, `npm --prefix playground test`, `npm --prefix playground run build`, `bash scripts/check-ux-regressions.sh`, `impeccable detect http://127.0.0.1:5173`.

## [historical/superseded] Checkpoint — S2-04 full signed-schema migration + fixtures (2026-12-07)

### Current task
Answer whether “full migration signed schema + fixtures” can complete in `agentid-core`, using intent-driven phases and no production implementation unless scope is confirmed.

### Finding
Cannot complete as currently scoped. Current v1 `Receipt.Body()` signs only `action`, `action_type`, `actor`, `decision`, `delegation_id`, `fleet`, `outcome`, `prev_hash`, `resource`; `id`, `issued_at`, `signature_alg`, `system`, `nonce`, schema version, approval/downstream fields are not fully signed. `id` is truncated `rcp_` + body SHA-256 `[:16]`; ID and `signature_alg` are not verified; `envelope_digest` is not recomputed; pre-signed fixtures break on signed-byte changes; S2-04 was reverted. Literal `id` inside `Body` + `id==Hash(Body)` is cryptographically circular; correct form is `id==Hash(Body-without-id)` full digest. Baseline `go test ./... -count=1` is GREEN; pre-existing uncommitted `internal/agentid/flow.go` duplicate `SignatureAlg` line is untouched.

### Decisions
- Conditional answer only; no production code changed and no signed fixture re-signed.
- Recommended versioned schema-v2 + explicit v1/v2 compatibility + regenerated v2 fixtures + no append-only history rewrite.
- Full F11 needs S2-18 time, S2-03 downstream, S2-05 approval evidence decisions or explicit scope cut.
- No task tool; adversarial fallback `opencode run --agent adversarial-reviewer` failed (`subagent, not a primary agent`, then `UnknownError`, ref `err_b638e396`); no finding report; no P0/P1 cleared.

### Open questions
Exact scope (full F11 vs smaller slice); strict can't-break-tests vs versioned fixture migration; v1/v2 chain migration; original envelope retention; `signature_alg` semantics for multi-sig/PQ; approval/downstream required fields; key ownership for regenerated fixtures.

### Completed
Research artifacts `intent-work/s2-04-full-migration/{research-plan,findings,direction,iterations}.md`; source/git/fixture inspection; baseline test.

### Pending / suggestions
Choose schema scope and compatibility; run TDD RED first; add schema version; fix sign order; verify every signed field; retain exact envelope; regenerate separate v2 fixtures; preserve v1; run full roadmap checks; adversarial review and user confirmation.

### Resume pointers
Read `intent-work/s2-04-full-migration/direction.md` acceptance criteria and `findings.md`; current production untouched.

## [historical/superseded] Checkpoint — S2-04 remaining (2026-12-07, this session)

### Current task
S2-04 remaining; no push; full correctness + integration; honest: can all `NOT` close? `CMS` external TSA? no network.

### Finding so far
Baseline `go test ./... -count=1` GREEN incl `integration`. Current `Body` signs `action,action_type,actor,decision,delegation_id,fleet,outcome,prev_hash,resource,issued_at,signature_alg,system,nonce`; `id=rcp_`+full sha256(`Body`-without-id); `id` NOT in `Body`; `VerifyReceiptExternal` already checks `id==rcp_+Hash`; `VerifyChain`/`VerifyHashes` do NOT verify `id` or `signature_alg`; `MaxClockSkew`(profile=30) NOT applied to `issued_at`; `timeLayout` no fractional; `TotalFor` string-compares `issued_at`; `envelope_digest` recorded + checked for approvals but NOT in signed `Body`/not recomputed from receipt; `approval*`,`downstream_status` not separately verified (approval durable = S2-05); `CMS` external TSA NOT verified offline (`BuildMockTimestampResponse` own-mock; `ParseTimestampResp` structural only; comment says CMS chain-of-trust = external openssl; `DefaultTSA=https://freetsa.org/tsr`, no network); NOT exactly-once. Pre-existing uncommitted changes (ledger.go/types.go/LIMITATIONS/fixtures) left intact. NOTE pre-existing flow.go has 4 duplicate `if receipt.SignatureAlg==""...` lines at HEAD (not my change; untouched).

### Decisions
- Cannot close ALL `NOT`. Close only offline non-schema-changing ones with TDD: `VerifyChain`+`VerifyHashes` verify `id==rcp_+Hash(Body-without-id)`; `VerifyChain` verify `signature_alg` non-empty + `==Signature.Alg` (primary; additional dual-sig algs unaffected). 
- NOT closing (honest hard limits/needs scope+S2-18/S2-03/S2-05 + fixture schema-v2 + keys): `MaxClockSkew`/`issued_at` time policy (S2-18); `timeLayout` fractional; `TotalFor` robust time; `envelope_digest` in signed Body + recompute (schema change); `approver`/`approval_id`/`approval_digest`/`downstream_status` extra signing (schema + S2-05/S2-03); `CMS` external TSA trust root offline/no network; exactly-once; full S2-04.

### Next move
TDD: `internal/agentid/s2_04_remaining_test.go` RED→GREEN; `go test ./... -count=1`; `go test ./integration/...`; `check-claims`+`check-limitations`; update LIMITATIONS; intent-work artifacts; adversarial review.


## S2-04 current-state reconciliation (2026-12-04; older than 2026-12-07 checkpoints; `docs/LIMITATIONS` + appended current checkpoints control)
- `Receipt.Body` 13 fields incl `issued_at`,`signature_alg`,`system`,`nonce`; `id` derived full-digest `rcp_`+SHA256(Body-without-id); `id` NOT in `Body` (not circular); `id` checked in `VerifyChain`,`VerifyHashes`,`VerifyReceiptExternal`,`Ledger.Append`.
- `VerifyChain` requires `signature_alg`, `signature_alg==signature.alg`, primary `Signature`, `Signatures`, `VerifySignature`; `VerifyReceiptExternal` checks `id`,`signature_alg`,`Signature`,`Signatures`,`VerifySignature`; `VerifyEvidenceBundle` rejects missing `id`.
- `VerifyAnchorCMS` local OpenSSL `VerifyAnchorCMS` + `-CAfile` + `-untrusted` + local TSA + generated CMS test; **not** real external TSA; **not** `VerifyAnchor` in-process; **not** push.
- Remaining NOT full S2-04 + NOT exactly-once + CMS real trusted TSA + pinned CA + real RFC3161 + rotation + revocation + CI + changed-head regen + envelope_digest + approval* + downstream + MaxClockSkew + schema-v2 + key custody + PQ/multi-sig + Python v1.
- Stale earlier `S2-04` checkpoint lines marked historical; current recorded facts here + `docs/LIMITATIONS`. 


## Current task — S2-05 schema-v2 + full production approval evidence
- accepted `docs/DECISIONS.md` D-S2-05-schema-v2; no repeat. 
- implement `schema_version=2`, full S2-05 approval + evidence + durable + replay + ordering + trusted keys + downstream reconciliation; v1 separate; no overclaim. 

## P1-L checkpoint (2026-12-22)
- Current task: ideal-state P1 slice P1-L - hard cut compile/validate to `agentid-mandate/v1` and rewrite the legacy test fixtures (TDD, smallest complete change).
- Decisions: a mandate without `schema_version` is rejected as import-only (P1-R14); one shared `v1Mandate(overrides)` test builder; pack systems/effects projections derive from `allow.permissions`; v1 YAML keeps v1 field names and types its integer scalars; promoted mandates chain `prev_version_hash`.
- Completed: hard cut (RED `TestCompileRejectsLegacyMandateAsImportOnly`), fixture conversion across compile/sign/pack/template/promote/simulate/doctor/discovery tests, `go test ./...` green, vet/gofmt clean, docs updated (`docs/ideal-state/IMPLEMENTATION.md`, `docs/LIMITATIONS.md`).
- Pending: commit.
- Resume pointers: `docs/ideal-state/IMPLEMENTATION.md` P1-L slice log; helper in `internal/agentid/mandate_v1_test.go`; draft upgrade helper in `internal/agentid/v1_draft_test.go`.

## P1-c checkpoint (2026-12-23)
- Current task: ideal-state P1 slice P1-c (worktree `/tmp/agentid-wt-c`, branch `p1-c`) - P1-R07 gate-side widening re-check and P1-R09 deployed lineage consumption (TDD, smallest complete change).
- Decisions: the widening verdict is committed inside the signed `BundlePolicy` (absent = not widening); the gate re-checks that signed verdict against the bundle signature set (at least two, pairwise distinct by kid and by verifying trusted key) and never re-derives the delta; `compile` signs the bundle with the operator-supplied bundle signers (two distinct required when widening); `mcp.json` records the projection lineage (mandate version/digest/provenance index) and the gate refuses a missing or stale lineage and re-checks the signed mandate against the configured floor.
- Open questions: none blocking.
- Completed: RED first (`bundle_widening_gate_test.go`, `deployment_lineage_test.go`), then the smallest implementation (`BundlePolicy.Widening` + gate dual-sign re-check, `--bundle-signer`, mcp.json lineage + `checkLineagePresent`/`checkLineageAgainstBundle`); `go test ./...` green, `go vet ./internal/agentid` clean, `gofmt -l` empty on changed files; LIMITATIONS/IMPLEMENTATION/P01 spec updated.
- Pending: commit on `p1-c`.
- Resume pointers: `docs/ideal-state/IMPLEMENTATION.md` slice P1-Y; gate check in `internal/agentid/bundle_sign.go`; lineage in `internal/agentid/deployment_lineage.go` and `mcp.go`.

## P2-A checkpoint (2026-12-23)
- Current task: ideal-state P2 slice P2-A - one attenuation lattice (`Attenuate`) as the only constructor of child constraints, with every R03 dimension, pair semantics, an unknown-dimension abort, indeterminate blocking and the R11 property/mutation suite (TDD, smallest complete change).
- Decisions: `Constraints` is the typed lattice view over the existing wire map (the document is kept so the meet returns exactly what was requested); hop dimensions expiry and depth travel in the view because they are delegation fields on the wire; a widening is an error rather than a silent narrowing; obligations use the whole `(role, dual, reason)` tuple as identity; the sum_max period rule treats an all-time cap as narrowest.
- Completed: RED first (`attenuation_test.go`, `attenuation_property_test.go`), then `attenuation.go` plus the issuance/validation/facade routing; `go test ./... -count=1` green, `go vet ./internal/agentid` clean, `gofmt -l` empty on changed files; docs updated (`docs/ideal-state/IMPLEMENTATION.md`, `docs/LIMITATIONS.md`).
- Pending: commit.
- Resume pointers: `docs/ideal-state/IMPLEMENTATION.md` slice P2-A; the lattice in `internal/agentid/attenuation.go`; the rule table `predicateAttenuation`; issuance wiring in `internal/agentid/delegation.go`; use-time wiring in `internal/agentid/validator.go`.

## P2-C checkpoint (2026-12-23)
- Current task: ideal-state P2 slice P2-C - hierarchical budget reservation (`Reserve` charges every ancestor key atomically), wired into the MCP decision path around the downstream effect (TDD, smallest complete change).
- Decisions: the store is a SQLite reservation ledger (`BEGIN IMMEDIATE`, busy retry as the receipt ledger) with caps registered per key and one path row per ancestor, so counter drift is impossible; tokens are single-use and envelope-digest-bound; TTL is evaluated from `expires_at`, so an elapsed hold is never counted and can never commit; caps come from the signed chain's P2 `budgets` (strictest wins), not from editable config; a lost reservation blocks in every mode.
- Open questions: none blocking. The compiler does not emit `budgets` yet, so R05 stays partial.
- Completed: RED first (`budget_store_test.go`, `budget_gate_test.go`), then `budget_store.go`, `budget_gate.go` and the `mcp.go`/`reload.go` wiring; `go test ./... -count=1` green, `go vet ./internal/agentid` clean, `gofmt -l` empty on changed files; docs updated.
- Pending: commit.
- Resume pointers: `docs/ideal-state/IMPLEMENTATION.md` slice P2-C; store in `internal/agentid/budget_store.go`; chain caps + amount conversion in `internal/agentid/budget_gate.go`; wiring in `internal/agentid/mcp.go` `handleRPC`.

## P10-A + P11-A slice 1 (2026-12-26)

- P10-A confirmed PASS (adversarial, HEAD c38c4f8): point `partial`, R04 `partial` only (direct-Act decision-only API + wrap child-forward). All other P10 rows shipped.
- P11-A slice 1 confirmed PASS: injected clock (gate/bundle/recert/attestation/approval/status/budget/lifecycle), 16-code reason catalog stamped on every receipt, generated explanations, coarse agent denials on every gate path, `agentid explain`, stage-ceiling projection + provenance, obligation-kind registry. Spec rows R01/R02/R05/R07/R11 shipped; R03/R04/R06/R09/R10 partial; R08 target.
- P3 residuals accepted as recorded debt: operational internal-error agent messages (receipt-append failures), stage-ceiling code assertion strength, constructor-only clock wiring + reload clock carry, connector-error falsifier, LIMITATIONS:48 S2-04 overlap wording.

## Whole-design program completion (2026-12-26)

P1-P21 ideal-state program complete at its partial labels: final adversarial sweep PASS (docs-consistency pass c91b91a, state recorded 16aa6dd). Remaining partials/deferrals are enumerated in IMPLEMENTATION.md tracker + DEFERRED.md; continue only on operator direction.

## Saved next-step options (2026-12-26, operator-directed pause)

Ranked by leverage; pick up when directed. Release v0.5.0 already
published (tag + workflow run 52016992281 success).

1. **Second-language verifier** — small independent verifier consuming
   `testdata/p20-receipt-vectors.json`; proves interop honestly.
2. **Residual polish bundle** — HTTP missing-key UNVERIFIED equivalence,
   full CheckReport struct, structured IntentRecord/started_at.
3. **HA completion** — SQLite ledger wiring + concurrent two-replica
   verdict falsifier (multi-host CAS remains D4-deferred).
4. **Broker depth (P9)** — OAuth exchange (D-17), sender-constrained
   leases (D-18), atomic workflow+ledger consumption (D-19).
5. **P1 tail** — full v1 field consumption end-to-end + provenance
   re-derivation gate.
6. **Design-first (need operator choices)** — per-customer key
   separation (P19-R09), error-budget promotion pause (P18-R09).
7. **Deployment-evidence items** — P8 G3/G4 production evidence;
   cannot be manufactured in-repo (needs a real deployment).

## Saved option 8 (2026-12-27): principal-keyed dynamic taint propagation

Prompted by DeepMind's security oversight agent (stateful
neuro-symbolic monitor; Temporal Knowledge Graph with trust/sensitivity
label propagation, session-scoped — cross-session attacks reached 80%
of unguarded rate in their red team). Our gate already keys authority to
the principal (mandate/delegation + durable stores outside the agent
process, compaction-proof by construction), but does NOT propagate
trust/sensitivity labels through data flow across calls: today's
provenance is static per tool mapping, and `ProvenanceTracker`
(provenance.go) is unwired in production. Candidate design: wire the
tracker into the gate keyed by principal_ref digest, persisted alongside
the durable stores (survives restarts), labels joined on read/write
edges; cross-session split-attack falsifier (read untrusted in session
A -> exfiltrate in session B must deny/require approval). Compare also:
FORGE (external monitor + event graph + Datalog) and nlip-depsguard
  (arXiv:2612.23238, deterministic package vetting — our gate has no
  package/URL reputation tier).

## Saved option 9 (2026-12-27): policy stewardship lifecycle (Mike Zhuo's ownership question)

First-principles read of Mike's thread question ("Who owns the
policy when the workflow changes weekly?" + valid-looking wrong-scope
calls), from the adopter's seat. Mandate primitives exist
(compile.go: ExpiresAt, Window, RecertifyEvery, BreakGlassRule
{role,dual,review_required}, ApproverRegistry, Purpose, DataClasses,
PrevVersionHash; registry.go schema-digest drift; receipts
simulate/promote) — accountability (who signed, dual-control widening)
is solved. Missing is stewardship: nothing turns observed drift,
shadow/simulate diffs, or recert-due into a drafted mandate delta for
the owner to sign; weekly tool/schema churn stays hand-edited JSON +
signing ceremony, so the lag failure mode is stale-deny (work stops,
pressure to widen broadly or bypass unwrapped) vs stale-allow
(wrong-scope passes). Candidate build: drift-to-draft generator
(registry drift + simulate diffs + recert due -> draft mandate delta,
owner signs), routine time-boxed widening via windowed attenuated
child mandates instead of root edits, new-tool classification
proposal flow from shadow evidence. Falsifier: timed weekly-change
drill (new tool + schema change -> enforce-ready mandate) done by
hand today; if it is minutes of manual JSON/signing, stewardship is
unsolved. Pairs with option 8 (contextual scope: dynamic labels catch
letter-allowed but session-wrong calls; Purpose/DataClasses are
declared, not per-call enforced context today).

## Current task — real-world gaps: design + exhaustive implementation (2026-12-27) — SUPERSEDED by the batch checkpoints below (kept as the dispatch record)

- Task: `docs/REAL-WORLD-GAPS.md` R1–R10 + invariants I1–I10 saved;
  operator directed: design-agent pass over the new fixes/features,
  then implement exhaustively in limiting-factor order (R1, R2, ...),
  TDD-first, each slice falsifier-tested + LIMITATIONS updated.
- Lanes: design-agent (single write: design doc) -> main impl
  (sequential) -> adversarial-reviewer (read-only, before done).
- Open questions: none blocking (R-2 decide-by-first-principles;
  R8 real-TSA provisioning + R10 pilot evidence are external-evidence
  items — build code-verifiable parts, record external evidence owed).
- Next move: dispatch design-agent with R1–R10 + code pointers.

## Real-world gaps batch checkpoint (2026-12-27, post-adversarial-fix)

- Landed + committed: gaps doc (1c155ec); R3a/R3b/R5a (1d15f8a); R1a
  (7b4c03d); R1b (5a21d6f); R2a–c (ed2170e..a2a63da); R9a (9befe6a);
  R3c (31dbb42). Adversarial review FAILed that batch (2 P1, 3 P2,
  3 P3); operator confirmed fix-all. Fixes landed in the follow-up
  commit(s): R3c compile branches (cosign skip + non-spend sources +
  action key) + validator discharge branch + obligation registry;
  R3a Review rollback; R2 empty-provenance=untrusted; R1b draft
  permission grants; P3 race guard, CLI tests, DEFERRED/D-06+D-19
  resolved. LIMITATIONS carries the per-slice labels + remainders.
- Still open at that checkpoint (all since shipped except externals;
  see batch-2 checkpoint below): R1c, R1b remainders, R3d, R4, R6,
  R7, R8, R9b–d, R10 pilot checker.
- Next move (done): adversarial re-review ran; batch-2 review fixes
  in e4e8da4 + follow-up fix batch. Residual unknown: one transient
  commit-check FAIL observed 2026-12-27 with the failing test not
  captured (two subsequent full runs exit 0; candidates: drill sleep
  timing, python-availability skip; owner: parent, reproduce on
  recurrence).

## Real-world gaps batch 2 checkpoint (2026-12-27, post R4-R10 slices)

- Landed since checkpoint above: R6 a-d (D-13a CI, D-04 lock/merge,
  D-05 inline compaction, D-16 shadow timer); R9b deny-spike, R9c
  dedupe+push; R3d escalation; R4a projections-from-import, R4b
  pack-digest-to-receipt; R10a pilot format+checker; R7a sender
  bindings (D-18), R7b exchange leases (D-17), R7c/d reputation file
  + scoped exceptions; R8 stdlib Python second verifier; R1c child
  window draft; R1b simulate-summary + recert-due in steward;
  R9d timed incident drill. Adversarial batch 1 fixes in 521db23 +
  f7dcd59. All pushed to origin main.
- Remaining open: R5b example HTTP client (design gates on operator
  confirming the no-SDK line); R4c timed cold-start + R9d stranger
  drill + R10 production pilot (external evidence, owed by pilots);
  steward recert-due has no recert-store view (doctor authoritative);
  reputation appeals are re-signed file versions (lifecycle appeal
  CLI future work).
- Next move: adversarial re-review of batch 2; then operator choices
  on R5b and pilot recruitment.

## Cage vision decision (2026-12-27, operator-directed)

- Operator chose direction B: define ideal-state vision first, then
  build toward complete encapsulation (not MCP-only). Vision doc:
  docs/architecture/cage-vision.md (invariants C1-C6, layers L0-L5,
  supervisor + gate socket + exec service + egress proxy, Linux
  Phase 1). MCP securing stays the shipped hero feature; cage is
  the product-level vision. Nothing in cage-vision is shipped.
- Open operator choices recorded in the doc: exec strictness,
  network default, macOS/Windows timing, cage binary vs library.
- Next move: operator answers open decisions (or accepts defaults);
  then design-agent spec for cage Phase 1 slices (supervisor,
  confinement primitives, gate socket, exec service) before code.
- Vision docs relocated to docs/vision/ (README versioning rule:
  never overwrite; new vN per revision). v1 = pre-cage scope record;
  v2 = cage (current). Operator decisions recorded in v2 header:
  defaults approved (allowlist exec, deny-all egress, cage binary
  first); decision 3 amended — universal agent surface (CLI + CI +
  embedded hosts, one supervisor/gate-socket contract, no per-product
  adapters), Linux Phase-1 proof behind that contract.
- Next move: design-agent spec for cage Phase 1 (supervisor +
  confinement primitives + gate socket + exec service) against v2.

## Current task — v2 cage exhaustive design (2026-12-29)

- Task: exhaustive implementation design for the v2 north star
  (docs/vision/v2-cage-confinement.md), first-principles-led.
  Lanes: S1 Linux confinement primitives (scout-researcher,
  read-only, Firecrawl/web) || S2 agent sandbox products +
  universal surfaces (scout-researcher, read-only) -> design-agent
  synthesis (single write: docs/architecture/cage-design.md) ->
  parent verification -> adversarial-reviewer (read-only).
- Decisions already approved (v2 header): allowlist-only exec,
  deny-all egress except gate socket, cage binary first, universal
  surface across CLI/CI/embedded hosts (no per-product adapters),
  Linux Phase-1 proof.
- Graded objectives: moonshot = full L3+L4 design (supervisor,
  gate socket, exec service, egress proxy, FS jail, evidence);
  attainable = Phase-1 Linux vertical slices with escape+task
  falsifiers; publishable-null = rigorous "cannot confine X because
  Y" boundaries per surface/platform (labelled, not hidden).
- Kill criteria for design claims: any primitive claim without a
  public source or local positive control (bubblewrap/landlock
  smoke on this host) is dead-on-arrival in the design.
- Next move: dispatch S1+S2 scout lanes in parallel.
- Design landed: docs/architecture/cage-design.md (1096 lines).
  Parent-verified reuse symbols at cited lines. Next: adversarial
  review of the design, then operator go/no-go on slice S0
  (host-probe spike: landlock enforce + userns cage smoke).

## Current task — cage design frozen PARTIAL + S0 spike (2026-12-31)

- Re-review-8 final verdict PARTIAL, no P0/P1 (commit d136f0f).
  Governing text §§20.14–20.16 internally consistent; residuals are
  P2/P3 text hygiene only. Operator froze design PARTIAL; S0 spike
  proceeds on empirical host facts instead of more doc rounds.
- Residual design debt (owned by slice owners at implementation):
  (a) superseded paragraphs surviving under precedence — §20.14
  exec-fd paragraph (S4 conforms to §20.16 SCM_RIGHTS+ack),
  §20.15 response paragraph HEAD/304 sentence (S5 conforms to
  §20.16), §20.11-N10 `cage-gate` bullet (S3 follows §3.1
  one-subkey), §20.8 handshake transcript (S3 picks §3.1 incl.
  mandate_digest; adds u64be stream_id), §20.13/§20.14 banners
  omit §§20.15/20.16 (banner hygiene owned by S1, first
  implementer); (b) §5.1 vs §20.9 env lists diverge (deny
  side fail-closed; S1 syncs); (c) actor table: CA step 3.5 +
  gate-spawn precondition/deadline, scrub/close-fds step, 101
  buffered-path exclusion (S1 proof obligations).
- S0 scope (design §12): probes P1–P7 + Landlock enforce test +
  go-landlock cgo/license answer + bwrap oracle capture. Report:
  docs/architecture/cage-s0-probe-report.md.
- S0 DONE 2026-12-31 (2230465 + review-fix commits 9ed3007,
  4233f4a, 59a8e97; final spot re-review PASS): probes P1–P7
  measured (ABI4 enforce+irreversible with same-file positive
  control; userns+netns+mntns lo DOWN; seccomp EPERM; cgroup
  REFUSED EACCES rootless → CG-E104/systemd-run path; P6
  comparator loud-refuse; P7 launch ok), go-landlock v0.11.3
  MIT/pure-Go answered, schema frozen in S0 report appendix.
- Next move: S1 entry conditions — strict-config (non-BestEffort)
  go-landlock enforce trial; §20.13/§20.14 precedence-banner
  hygiene (S1-owned); systemd-run R2 limits properties probe
  (MemoryMax/TasksMax) gates S2 ladder. Then S1 supervisor +
  namespaces + stdio smoke per design §12.

## Current task — cage exhaustive implementation S1–S7 (2026-12-31)

- Operator directive: exhaustive implementation, TDD + Ponytail,
  decisions by first-principles long-term correctness (R-2).
- Artifacts: intent-work/cage-implementation/{research-plan,direction}.md.
- Architecture decision: one binary, three entry modes (supervisor
  library RunCage + __cage-bootstrap + __cage-shim re-exec); gate
  binary splits out at S3 when a second process exists.
- Order: S1 confinement smoke → S2 FS jail → S3 gate socket →
  S4 exec service → S5 egress → S6 receipts/kill → S7 CI/hardening.
  Per-slice: RED tests → minimal GREEN → commit-check → commit →
  adversarial-reviewer before next slice.
- Open: Q2 pidns fork mechanics, Q4 clone3-vs-Go-runtime (falsifier
  decides; deviation = recorded errata).
- S1 DONE (adversarial PARTIAL 4×P1/8×P2/3×P3 → all fixed in
  place, re-review pending): falsifiers green — scrub unit,
  metadata-unreachable smoke, env-scrubbed smoke, pid1 reaps,
  mount-oracle subset; CLI verified end-to-end (CG-E104 refuse
  with zero agent side-effects; --limits optional labelled
  degrade runs confined). Findings carried: mknod refused in
  userns → per-node bind staging; whole-mount /dev bind refused
  (locked) → per-node binds; cover tmpfs hides /tmp binaries +
  workspace source → /proc/self/fd staged binds. Q4 resolved:
  clone3 allowed (glibc pthread_create measured; design errata).
- S2 DONE + re-review PASS (scoped; P3 residuals fixed round-4).
- S3 DONE (rounds applied; final spot-checks in commits): gate companion + handshake +
  mcp.forward parity + foreign-cage rejection + cgofree build;
  CLI --gate-config/--mandate-digest. Next: S3 review -> S4
  exec service.
- S1 review fixes round 2 applied (fail-fd CLOEXEC sweep +
  in-agent forge falsifier, thread-self check, symlink guard,
  drain-before-close, --limits validation, EXECUTE-allowlist
  deferral recorded S2). Next: re-review, then S2 FS jail.
- S1 re-review PASS (scoped). S2 DONE (rounds applied; final spot-checks in commits):
  EXECUTE allowlist + loader enumeration, normative tables doc,
  fd close-all (non-CLOEXEC inherited only), /run+propagation,
  masked-creds distinguishing falsifier, symlink escape, limits
  seam P4. Next: S2 review -> S3 gate socket + mcp.forward.
- S6 DONE (rounds applied; final spot-checks in commits): receipts chain + anchoring,
  killswitch denies, kill-9 collapse falsifier.
- S7 DONE (rounds applied; final spot-checks in commits): embedded stub fd3 channel,
  in-cage labelling refusal, CI-binding escape suite
  (synthetic/local), CLI --cage-spec mandate binding.
  Cage program S0-S7 implementation complete on this host;
  ephemeral-runner CI proof + pilot evidence remain owed
  (external-evidence class).
- S5 DONE (rounds applied; final spot-checks in commits): egress proxy complete
  (buffered + CONNECT blind/MITM, resolve-pin-block, inject,
  DPoP, SNI peek). Next: S5 review -> S6 receipts + kill.
- S2 DONE + re-review PASS (scoped). S3 DONE + spot re-review
  PASS (scoped; rounds 2-4 fixed).
- S4 review fixes applied (req caps via json.Number, basename/
  tie/global matching, timeout taint join, tok.Argv binding,
  covered-canonical identity). S4 DONE (rounds applied; final spot-checks in commits):
  exec service end-to-end
  (gate decision, signed token, sub-cage spawn, timeout/cap,
  gate_access fd, taint join). Next: S4 review -> S5 egress.

## Checkpoint 2027-01-01 (page v3, section-by-section)
- Cage S0-S7 + final round SHIPPED (through 4ad0258); page v1 (825d10d) and
  v2 (88ed6f0) published; v2 frozen snapshot built locally in v3 draft tree.
- Founder rejected v2 refund hero (too niche) and full-page rush builds.
  New process: one section at a time — research/copy (best relevant agent) ->
  founder approves copy -> next section. NO page build/publish until all
  section copies approved.
- Section 1 (hero) APPROVED Candidate A: "Every serious agent needs scoped
  authority, not master keys." Category line after proof pane: "AgentID —
  the runtime intent-based authorization layer every serious agent will
  need." Wording: scoped/expiring (never universal single-use; resolves
  adversarial P2). Bounds inline: routed paths (enforce mode), unwired
  uncovered; cage Linux + residuals adjacent.
- Sources: docs/authority-broker/MANIFESTO.md + CATEGORY.md (category,
  six must-haves, two-question test), docs/vision/v1+v2 (MCP depth = hero
  benefit beat; cage = only road out).
- Uncommitted v3 draft in tree (master-keys H1, versions/v2 snapshot, og,
  tests 26/26, claims PASS) is SUPERSEDED draft — rebuild from approved
  section copies; do not publish as-is. Adeo email draft held at
  /tmp/opencode/adeo-email-draft.md.
- Next: Section 2 copy (problem/pain: ambient authority three layers).
- UPDATE same day: S2-S7 copies APPROVED by founder (storyteller specs):
  S2 "Accountability stops at the account. Harm does not." + 3 beats;
  S3 "At the MCP boundary, outside your agent." 5-step walk + old/new table;
  S4 "Outside the gate, there is no road out." beats + diagram labels +
  adjacent residuals; S5 "Check the denial yourself." witness/verify/rerun
  (verify cmd = agentid evidence verify --file; numbers policy drops naked
  latency; denominator = Ryzen 3 3250U full label if used);
  S6 "Where the answers are still no." 6-item coda;
  S7 "Install it. Run one call. Read the denial." brew ladder, timing
  microcopy WITHHELD until fresh-HOME brew falsifier passes.
  Next: design-agent build spec -> frontend build -> verify -> local render
  -> founder publish signoff. Open build risks: brew tap form freshness
  UNKNOWN (reconcile via falsifier), downstream_calls=0 token may need
  capture adaptation, og regen from new hero.
- UPDATE (2027-01-02): CUSTOMER PAGE LIVE at /customers/ (commits
  20245cc + ea8839b, Pages green). 7 frozen sections; Scenario-01 replay
  re-recorded on current binary (denied_no_matching_permission, ids
  4542012a/b2882de3/1ca02e49, seed d132505); S5 incident cards all kept
  after primary reads (intent-work/agentid-customers/S5-VERIFICATION.md);
  partner CTA = GitHub Discussions (enabled 2027-01-02, gate rewritten
  green). Adversarial re-review CLEAR (2 P3s: stepped-frame sequence
  coherence, appendix card3 quote — quote since added). Owed recorded:
  brew-host falsifier, ephemeral-runner CI, pilot/auditor, P3 brew .rb
  tail + 981-999px wrap, Adeo email draft still held.
- UPDATE (same day, founder auto-approved recommendations, publish LIVE):
  v3 built per BUILD-SPEC (intent-work/agentid-v3/), adversarial FAIL ->
  fixed (ephemeral-logs residual truth; installer sync-generated),
  release v0.5.1 cut (printer commit 1a45097) + binary token-verified,
  captures/og resynced at v0.5.1, installer rung self-contained (29f2c8d),
  re-review CLEAR. Live: rajat397.github.io/agentid-core/ (v3 root),
  /versions/v2/ + /versions/v1/ frozen. Owed recorded: brew-host tap
  falsifier, ephemeral-runner CI, pilot/auditor, Adeo email draft held
  (/tmp/opencode/adeo-email-draft.md). Local serve: 127.0.0.1:8796 dist.
- UPDATE (2027-01-01 later): frontend-polisher engine built + passes #1-4
  shipped live (be0d622, b74cb47, 188f897, dd43057); 8 design repos cloned
  to ~/.config/opencode/frontend-polisher/sources/. CUSTOMER PAGE approved:
  hybrid Flight-Recorder(#1)+Envelope(#2) concept at shared-domain
  /customers, conversion = design-partner call (NO customers/pilot/auditor/
  pricing exist — dates-not-badges matrix required). Research packets:
  last30days pain denominators (96.5% approval rubber-stamp n=12,693;
  Apiiro 1,122/104,185 settings files w/ secrets), infra-lab anatomy,
  internal docs synthesis (wallet owner UNKNOWN). Process: section-by-
  section storyteller copy -> founder approves -> design spec -> build ->
  polisher -> adversarial -> publish. Next: customer S1 hero copy.

## Checkpoint 2027-01-01 (Basis/Orbit fellowship application draft)
- Current task: draft Basis application answers from canonical truth (latest deck `docs/pitch/DECK.md`, FOUNDER-MEMO, vision v2, PRODUCT.md, LIMITATIONS, this checkpoint chain). Draft: `intent-work/basis-application/DRAFT.md`.
- Decisions recorded in draft: checkboxes Engineer + Operator; cage described as shipped S0–S7 on Linux with routed-path bounds (Jan-1 truth supersedes Dec deck partial language); no customers/pilots claimed; exam numbers only with denominators.
- Open (founder to confirm before submit): (1) unrelated-obsession line — absent from all sources, placeholder left, not invented; (2) ask posture conflict C1 — DECK.md $500k SAFE vs FOUNDER-MEMO introductions-first; (3) regenerate DECK.pdf (2026-12-19, predates shipped cage) before uploading.
- Verification this checkpoint: `bash scripts/check-claims.sh` exit 0 (vocabulary gate only, per its own note). Adversarial review of the draft: pending at checkpoint time.
- Next move: founder answers the three open items above; then final copy pass + submit. Resume: read `intent-work/basis-application/DRAFT.md` ledger first.
- Update (same day): copy-paste HTML generated at `intent-work/basis-application/basis-copy.html`, served at http://127.0.0.1:8899/basis-copy.html (python http.server, pid in /tmp/opencode/basis-http.pid). Verified per registry R5 via chrome-devtools-axi: open+snapshot (all 7 copy blocks present), click Copy on best-thing block -> status "Copied — 191 words", screenshot /tmp/opencode/basis-copy.png read by eye. Banner on the page records the pending P1 bounds; page is Draft v1, not submit-ready. Adversarial P1/P2 fixes still await founder confirmation (Q1 obsession line, Q2 full-time status).
- Update (same day, founder-directed investor-language pass): founder flagged internal build labels in investor copy ("shipped S0–S7, release v0.5.1 this week") — correct: Basis/investor readers fund founders and insight, not release notes. Paste-ready sections rewritten plain (founder-first Goldman -> insight -> public demo proof -> honest bounds; no S0–S7/v0.5.x/Landlock/seccomp/full-time in copy blocks; internal ledger keeps factual state). HTML synced to Draft v2; verified: textarea jargon scan hits [], `check-claims.sh` exit 0, served page grep S0–S7 = 0, browser eval shows v2 openings. Residual: adversarial re-review of v2 + Q1/Q2 founder lines still pending before submit-ready.
- Update (same day, humanizer + vc-partner pass -> Draft v3): `humanizer` skill applied to paste blocks (em dashes/negative parallelisms/tidy triplets cut, curly quotes straightened, rhythm varied; bounds preserved). `vc-partner` agent thread ses_d2dcacb98ffeLwRXG69iXFLdEM returned steelman + 9-item kill list; applied: one hero (agentid, Goldman demoted to grounding clause), named buyer (teams letting coding agents touch real systems), bounded claim ("on the paths it covers"), belief restructured belief-first with hook closer, single now/next unit (50 checked actions/week x 2 weeks), exams compressed to one clause, past-tense status-safe work history. Learnings L21/L22 appended to agent-identity partner-learnings.md by parent. HTML synced from DRAFT.md (scripted, heading-bounded) and browser-verified: textarea lengths 18/40/949/619/122/529/675, jargon scan clean except obsession placeholder block, screenshot /tmp/opencode/basis-copy-v3.png, check-claims exit 0. Still pending: founder obsession line + status confirm + fresh demo run; adversarial re-review of v3.
- UPDATE (2027-01-02):   competitor adopts #1-#4 shipped live: formula
  strip, compare factory (4 pages), secret-scan tool, glossary +
  breach-cadence process (DESIGN.md). AgntID teardown:
  intent-work/competitor-agntid/ANALYSIS.md. Next candidates: hosted
  receipt verifier, recorded refund-action scenario (manifest standard),
  5-lead hero comprehension test.
  CORRECTION (2027-01-02 later): AgntID is founder-owned (ChatGPT-built
  reference asset), not a competitor; ANALYSIS.md corrected — adopt
  presentation patterns, never import unverified AgntID capability claims.
