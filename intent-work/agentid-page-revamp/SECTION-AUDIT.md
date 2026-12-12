# Legacy page sections vs the vision — section-by-section audit

*Companion to PRODUCT-MEMO.md. Scope: every page section NOT created or
materially rewritten by the ideal-state revamp (commits 32a998e, 3391241),
read in full at playground/index.html:176–517. New sections (hero, loop,
why-agentid, scenarios, faq) are out of scope per the founder's brief.*

## Yardsticks (from the transcript via the memo)

- **V1 Core** — replace ambient standing credentials with scoped delegated
  authority (R30). Deny+prove is the enforcement moment, not the product.
- **V2 Boundary** — authorize once per agent at its authority boundary;
  enforce centrally. Per-tool/per-call wiring is the rejected framing (R15).
- **V3 Order** — deny first at the credential boundary, prove second (R12).
- **V4 Wedge** — one painful problem, one consequential path, expand (R11).
- **V5 Evidence** — numbers carry denominators; no laundered statistics (R10).
- **V6 Adoption** — minutes to first denied receipt; harness-native;
  accountless local activation (R19–R28).
- **V7 Mandate** — one human-readable signed mandate (target), fragmented
  today files labeled as today (R17/R18).
- **V8 Sequence** — incident/demo before standards/audit detail (R12).
- **V9 Fatigue** — budgets auto-approve routine; humans paged only at thresholds (R5).
- **V10 Boundary of charge** — free local core forever; paid later for team/org control (R28).
- **V11 Audit honesty** — standards mapped as design targets with gaps stated,
  never as endorsement or compliance (R7/R9/R10).

Scope notes: nav (index.html:16–46, desktop + mobile duplicate) is treated
under §4; hero excluded as new-section content; README legacy sections are
outside this page-section brief and scheduled separately if wanted.

Verdicts: **ALIGNED** · **MINOR DRIFT** (wording) · **PARTIAL DRIFT**
(framing/order) · **CONTRADICTS** (states rejected framing as lead claim). Grading discriminator (F13): ALIGNED = no reader-
model friction; MINOR DRIFT = wording friction only, same claim class;
PARTIAL = framing/order friction; CONTRADICTS = rejected framing leads.

## Summary table

| # | Section (lines) | Verdict | One-line reason |
|---|---|---|---|
| 1 | stats-band (220–225) | MINOR DRIFT | Wedge metrics only; "tool path" wording (F13 discriminator) |
| 2 | #start cards (177–218, semi-touched) | MINOR DRIFT | Today/target split good; card 04 receipt-led |
| 3 | #value "3am question" (228–251) | CONTRADICTS (lead) | Incident/deny-led — the pre-R30 core leads verbatim (F1) |
| 4 | #thesis "standards trail" (254–264) | PARTIAL DRIFT | Honest, but standards sit too high (V8) |
| 5 | #system (267–278) | PARTIAL DRIFT | Strong V1/V2 framing, but unqualified universals + OTEL card (F3) |
| 6 | #paths (281–290) | ALIGNED | Audience routing, no contradictions |
| 7 | #proof (293–312) | PARTIAL DRIFT | Crypto/OTEL proof leads; mismatch verb unscoped |
| 8 | #moat (315–330) | PARTIAL DRIFT | Moat = signatures, not mandate/integrations |
| 9 | #flow journey (333–375) | PARTIAL DRIFT | True mechanism, per-call narrative (V2/V7) |
| 10 | #run (377–404) | ALIGNED | Clone→receipt in minutes (V6) |
| 11 | #download (407–422) | ALIGNED | Signed installer; no vision conflict |
| 12 | #evidence adapters (425–466) | SPLIT: CONTRADICTS head / ALIGNED body | "Just a tool call" = rejected R15 framing |
| 13 | footer (508–514) | ALIGNED | R30 supporting line, correctly subordinate |

**Overall:** the claims gate (scripts/check-claims.sh) checks only a fixed
list of banned claim-words — its PASS proves nothing
about narrative honesty, and this audit's own findings list unscoped
present-tense claims the gate cannot catch (OTEL mismatch verb §7, #system
universals §5, #flow credential-carrying lead §9). Those are honesty defects
separate from gate status. Narrative mismatch: the legacy middle still tells
the pre-R30 story (incident → standards → cryptography → per-call journey)
while hero/loop/scenarios tell the broker story; a top-1% reader meets the
old core three sections in a row after #start.

---

## 1. stats-band (220–225) — MINOR DRIFT

Content: 1 tool path to start · 2 demo receipts (denied/allowed) · 0 vendor
calls to verify · 1 offline bundle.
Vision test: pure wedge metrics (V4/V6) and the offline-proof invariant.
Only friction: "tool path" is per-tool vocabulary against V2 — but the wedge
legitimately starts on one path (R11), so this is wording, not framing.
**Action: keep;** rewording to "one guarded path to start" removes the friction and restores ALIGNED under the F13 discriminator.

## 2. #start (177–218) — MINOR DRIFT (semi-touched, included for completeness)

Cards 01/03 were rewritten in the revamp (scoped authority; today/target
mandate split — good V7 labeling). Residual legacy drift: card 04
"What do you get? One receipt per decision" still sells proof as the product
(V1: receipts are the evidence moment, not the product); card 03 heading
"Route a path through the gate" is per-path framing (defensible as wedge).
The why-not-hooks note (216) is accurate and scoped.
**Action: keep;** reword card 04 toward the loop outcome ("authority you can
hand over") when next touched — pinned assertion "One receipt per decision"
(ux-regressions.test.ts:84) moves with it (F8).

## 3. #value "The 3am question" (228–251) — CONTRADICTS (lead) / ALIGNED (cards)

Lead: "An over-cap call fires at 3am… You show a signed denial — and the bad
call never ran." Card 01 is genuinely strong (bound approval, envelope,
no stale Slack button — V9/R3). But the section's organizing idea is the
incident moment: deny + prove at the bad event. R30 explicitly rejected
exactly this core as "too narrow and event-driven… resembles a smarter hook."
Under the audit's own definitions this grades CONTRADICTS, not partial:
the rejected framing is the section's lead claim, verbatim in substance
(F1). Cards 01/03 individually align (V9 bound approval; V4 wedge).
Under the vision the lead should be ambient authority ("the agent already
had your production token"), with the 3am story as its consequence.
Card 03 (one path, expand; pricing after pilot) aligns V4.
**Action: rewrite lead** to root cause; keep cards 01/03; keep 02.

## 4. #thesis "The standards trail" (254–264) — PARTIAL DRIFT

Content is exemplary honesty: draft labeled draft, "no NIST endorsement",
inference flagged as inference (262). Framing defect inside the lead:
"how agents prove authority per action" (257) is per-action vocabulary V2
rejects (F11). The placement defect is gravity:
a standards section sits fifth on the page, before system/proof/run — the
exact sequence R12 warned against ("standards/proof below" the demo).
Nav reinforces it: first nav item is "Thesis" → #thesis.
**Action: demote** to below #proof (single consistent target, F9); nav
order → Loop, Why, Proof… in both desktop and mobile navs (F12).

## 5. #system (267–278) — PARTIAL DRIFT (was ALIGNED; downgraded F3)

"None has authority by default" + "separates the agent that reasons from the
boundary that decides" is V1/V2 in one sentence. Cards map cleanly:
identity chain (attenuation), credential-holding PEP ("agent sees tools…
never the credential"), deterministic deny-overrides, offline evidence.
Minor gaps vs vision: card 01 describes today's delegation chain without
the today/target label V7 now requires elsewhere; no mandate-compilation
mention. Defects vs vision (F3): copy is unqualified universal present tense
— no "on routed paths / unwired stay uncovered" qualifier. Card 04 says
"OTel spans… travel in one bundle" (275) while §7 establishes the OTEL block
is a static demo example; §5 and §7 must not disagree.
**Action: keep framing;** add routed-path qualifier to lead + cards, remove
OTEL spans from card-04 bundle list (or label static-demo), add today/target
clause to card 01.

## 6. #paths (281–290) — ALIGNED

Three audience doors (standards reviewer / developer / auditor), developer
card is pure V6 ("clone, quickstart, inspect a receipt"). No rejected
framing anywhere. The standards card's first position mildly echoes §4's
sequence issue, but as audience routing it is legitimate.
**Action: keep as-is.**

## 7. #proof (293–312) — PARTIAL DRIFT

Honesty mechanics are right: outputs regenerated per deploy; OTEL block
labeled static (296, 309). Vision drift is emphasis: the three proofs are
evidence-bundle format, dual-signature crypto, and OTEL reconciliation —
the page proves *cryptography and telemetry*, while the memo's evidence
plane (§4.3) makes the denial moment the primary proof. Two specifics: (a) OTEL card present-tense "divergences
raise agentid.mismatch" and "Five spans per action" (309) are unscoped —
mismatch detection is demo/static (F13),
and per memo §4.5 observability is explicitly a non-goal; (b) a Dean-reader
asks "what does the gate cost per call?" — no latency/throughput figures
anywhere, though R21 made published benchmarks an invariant.
**Action: keep bundle/PQ cards;** scope the mismatch verb ("in the demo
reconciliation…"); add one benchmark line (gate latency, measured) or label
it roadmap.

## 8. #moat (315–330) — PARTIAL DRIFT

Heading is correctly directional ("would make…hard to copy", R3-era fix),
but the lead asserts present-tense advantage — "The advantage is a
verification path…" (318) — which the conditional heading does not license
(F13).
But the four moat items are verification-path, two signature types,
denial-first, public trail — a cryptography moat. Memo §3 (a16z lens) names
the actual final-state moat: mandate packs in Git, harness/gateway
integrations everywhere, portable customer-owned evidence history.
Dual-signing ML-DSA-65 is replicable by any follower in a sprint; it is a
feature, not a moat. "DENIAL FIRST" also re-centers the pre-R30 core.
**Action: rewrite the four items** around packs/integrations/portable
evidence; keep "nothing to call" as one item.

## 9. #flow journey (333–375) — PARTIAL DRIFT

Steps (extracted from the JSON payload): principal initiates → delegation
certificate issued → agent receives authority, not secrets → tool call
becomes envelope → locally derived decision → downstream only on allow →
receipt minted → offline bundle closes loop.
Mechanism: step 3 ("receives authority — not secrets") is V1 — but the
section lead says "an agent carries [a credential]" (336) and step 1 detail
says authority "must be issued as a signed, narrow credential" to the agent
(:374 JSON). That is credential-carrying framing, the opposite of the broker
core (F6).
Narrative drift: the journey is per-call from natural-language request —
no mandate exists in it before the request; the delegation is issued
inside the story. Under V2/V7 the mandate precedes the agent; the journey
should open with "mandate signed last month" not "a human initiates" per
action. Secondary: the 3D certificate theatre contradicts the Karpathy
lens (demoable beats decorated) and carries dev-key artifacts
(`kid: dev_pq_key`) that invite "is this production?" questions the lead
must then spend a sentence disarming.
**Action: keep generated mechanism unchanged** — steps are generated from
a real Go run on deploy (pinned, ux-regressions.test.ts:17), so rewriting
step content to a fictional mandate-first opening would falsify that claim.
Reframe only via labeling text *around* the generated steps (a TARGET note
that the final-state journey opens with a signed mandate), and fix the
lead's credential-carrying sentence;
consider simplifying the 3D stage (roadmap/desktop polish, low priority).

## 10. #run (377–404) — ALIGNED

Cold-clone → quickstart → demo → export → verify (+crosstest), real
regenerated terminal capture, "no cloud account, no SDK" — textbook V6
(Ollama/Clerk lessons) and the Karpathy demo standard. Minor: bundle
includes `go test ./...` — against page copy "The same commands run in CI on
every push" (380), a sharp reader running tests today meets the 3
pre-existing Python anchor failures (CI run 48968369207, 2026-12-12, test
job; playground job green after 3391241). The captured demo output is NOT
green-path only: it includes the over-cap denial (step 2, :397) and
tamper-detection failure (step 5, :400) (F7).
**Action: keep.** Consider a shadow-mode next-step line pointing to #start.

## 11. #download (407–422) — ALIGNED

Signed release, checksum+Sigstore verification, Homebrew/container — the
distribution ergonomics R22 demanded, no vision conflict, claims regenerated
per deploy. Only note: installer-centric framing is fine because it serves
local-first activation; under V10 the paid control plane is later, unstated
here — acceptable (page goal is activation, not pricing).
**Action: keep as-is.**

## 12. #evidence / adapters (425–466) — SPLIT VERDICT

- **Adapters head (428): CONTRADICTS.** "Bring your harness. It is just a
  tool call." is word-for-word the per-tool framing R15 forced us to abandon
  ("users will not cover every tool boundary individually").
- **Rendered setup copy (main.ts:375–545): CONTRADICTS (same framing,
  deeper).** The nine setup titles/notes are injected JS, not static HTML:
  MCP "Wrap an MCP stdio server" (per-server wrap; note itself broker-
  accurate, :379); Claude "Add a PreToolUse command hook" with per-tool
  matcher `mcp__<server>__<tool>` (:390–400; note honestly states allowed →
  normal permissions continue, :391); LangChain "one middleware entry"
  (:416, closest to agent boundary; fails closed ✓); ADK "before-tool
  callback" (:436); CrewAI "global PRE_TOOL_CALL hook" (:456); SK
  "function-invocation filter" (:474); AutoGen "runtime intervention
  handler" (:492); OpenAI "tool-input guardrail" (:512 — guardrail
  vocabulary memo §4.5 places outside the product, though the note correctly
  names the blocking seam); n8n per-tool gate sub-workflow (:529). Seven of
  nine are per-tool-call seams — mechanically necessary today, but every
  title frames the tool seam, none mentions mandate or agent boundary, and
  counts "9 harnesses, 8 adapters" (pinned at ux-regressions.test.ts:44–45)
  rank integration count above mandate/broker value.
- **Evidence grid + limits band (449–458): ALIGNED.** Claim→source→code,
  hardening limits named plainly (CMS chain, PQ second-language), tamper-
  evidence-not-proof, uncertified — V5/V11 at their best.
- **Community band (459–464): MINOR DRIFT (F11).** Standards-first link trio
  (GitHub / Standards matrix / Threat model) inside #evidence; harmless as
  closing links, but it extends the standards-first gravity §4 flags.
**Action (resized, F2/F8):** rewrite heading AND setup titles/notes to
agent-boundary framing; heading copy must carry a TARGET label ("One
mandate around your agent — target; today: one paste-in gate per harness"),
since mandate-around-agent is target state. Test impact: pinned counts at
ux-regressions.test.ts:44–45 move if counts change. Keep grid + limits band
untouched; community band keep or demote with §4.

## 13. Footer (508–514) — ALIGNED (subordination only; F10)

The footer carries "Prove who authorized an agent action" (510) — the
pre-R30 R1-era line (transcript R1), NOT R30's retained supporting line
("Stop the agent action you never approved. Prove everything you did.",
transcript R30). ALIGNED holds only because the footer is subordinate
position; attribution corrected here. Opportunistic: swap to the R30
supporting line when touched. Links sensible.
**Action: keep position;** optional line swap.

---

## Cross-cutting findings

1. **Order tells the old story in the middle.** Sequence after #start:
   stats → incident (#value) → standards (#thesis) → system → paths →
   crypto/OTEL proof → signature moat → per-call journey → run/download.
   Reconciled target order follows R12 (hero → denial demo → quickstart →
   permanence → by-harness → honest limits → standards/proof) and memo §6:
   stats → system (aligned framing) → run/flow demo (with §9 labeling) →
   adapters (distribution proof, mid-page per R12, head rewritten §12) →
   proof → moat (rewritten) → thesis below #proof (single demotion target)
   → evidence/paths. Cheapest moves: §12 adapters rewrite, §3 #value lead,
   §4 thesis demotion.
2. **Gate PASS ≠ honesty PASS (F4).** check-claims.sh verifies vocabulary
   only; the unscoped present-tense defects in §5/§7/§9 stand regardless of
   gate status. No legacy section fabricates a *gated-vocabulary* claim.
3. **Benchmarks remain the known gap** (R21): no latency/false-positive
   numbers anywhere on the page; §7/§8 both feel it. Either measure and
   publish one honest line, or the moat/proof sections keep overclaiming
   by emphasis.
4. **Dev-key/demo artifacts** in #flow (kid dev_pq_key) are the only place
   a cold reader can mistake demo for production; the lead sentence
   ("real Go run") is true but doesn't say "demo keys".

## Recommended fix order (when the founder confirms)

1. §12 adapters heading + setup titles/notes (main.ts) to agent-boundary
   framing — TARGET-labeled (mandate-around-agent is target state); pinned
   counts ux-regressions.test.ts:44–45 move if counts change. [Removes one
   CONTRADICTS; not one line.]
2. §3 #value lead rewrite to ambient-authority root cause (one paragraph;
   removes the other CONTRADICTS lead). Labels: none needed (root-cause
   framing is current-honest).
3. §4 demote #thesis below #proof (single target); nav Loop-first in BOTH
   desktop and mobile navs.
4. §8 moat rewrite to packs/integrations/portability — final-state moat,
   must carry TARGET labeling; sized as a rewrite, not a line edit.
5. §7 scope mismatch/five-spans verbs + benchmark: publish one MEASURED
   gate-latency line or label benchmarks roadmap — requires a measured
   artifact, not copy alone.
6. §9 #flow: fix lead credential-carrying sentence + TARGET framing note
   around generated steps only (do NOT rewrite generated step content;
   pinned at ux-regressions.test.ts:17).
7. §2 card 04 (pin :84 moves) + §5 card 01 label touch-ups (opportunistic).

---

## Completion appendix (2026-12-12)

All fix-order items are now applied or explicitly deferred:

| Item | Status | Commit |
|---|---|---|
| 1 adapters heading + setup copy | Done (agent-boundary, TARGET-labeled; setups later rewritten to curl/HTTP examples in Go-only batch) | afd8996, b07ae3d |
| 2 #value lead ambient-authority | Done | afd8996 |
| 3 #thesis demote + nav Loop-first | Done | afd8996 |
| 4 #moat packs/integrations/portability | Done (TARGET-labeled) | 3538bac |
| 5 #proof verbs + benchmark | Done: verbs scoped (3538bac); latency measured locally 2026-12-12 via committed Go harness tools/benchgate (hook-serve purchase_ads deny path incl. dev/default receipt signing, 10 warm-ups excluded, n=200, nearest-rank, loopback, AMD Ryzen 3 3250U: p50 4.0ms / p95 8.4ms; raw result + rerun in benchmark-2026-12-12/) and published with full method; harness-wide benchmarks remain roadmap | 3538bac + this batch |
| 6 #flow lead + TARGET note | Done (generated steps untouched) | 3538bac |
| 7 card touch-ups | Done (#start cards via 746da2e; #system qualifiers/OTEL via 3538bac) | 746da2e, 3538bac |
| Footer R1→R30 line | Done ("Stop the agent action you never approved. Prove everything you did.") | this batch |
| Stats-band wording | Done ("guarded path to start" → ALIGNED under F13) | this batch |

Deferred with justification:

- **#flow 3D stage simplification** — audit marked low priority; journey
  DOM tests pin the stage structure. Revisit only as part of a journey
  redesign, not as copy alignment.
- **Community band** — kept as closing links; the standards-first gravity
  concern lapsed once #thesis demoted below #proof.
- **Python anchor fixture regeneration** — moot: Python removed
  (b07ae3d); Go anchor fixtures/tests pass on the root copies.
