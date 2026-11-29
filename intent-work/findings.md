# Findings — agentid-core UI/UX

## R1 UI surface and deploy path (confidence: high, primary files read)
- `playground/` is a Vite + TypeScript app (deps: gsap, three; dev: vitest, jsdom, tsc). `index.html` (253 lines) carries generated capture markers `DEMO_CAPTURE`, `EVIDENCE_CAPTURE`, `PQ_CAPTURE`, `OTEL_CAPTURE`, `FLOW_ALLOW_DATA`.
- `src/style.css` (366 lines) holds all tokens and layout; `src/main.ts` (583 lines) owns journey autoplay/branch, copy buttons, adapter tabs, 3D lazy init, header scroll; `src/journey3d.ts` (168) renders WebGL; `src/journey-model.ts` (55) pure model.
- `.github/workflows/pages.yml` regenerates captures via `scripts/sync-playground-captures.sh` into `index.build.html`, builds, then replaces `dist/index.html`. Any redesign must keep markers and this ordering.
- `scripts/check-ux-regressions.sh` greps eight CSS invariants. LF3 confirmed: guards are text checks, not rendered evidence.

## R2 Product truth and audience (confidence: high, README/docs + operator answer)
- Mechanism: signed narrow envelope → credential-holding PEP → offline-verifiable receipts; ES256 + ML-DSA-65; no hosted verification path. Apache-2.0 core, commercial operator layer by contact.
- Operator confirmed three audiences equal: developer, standards reviewer, auditor. Hero proof = signed decision ledger. Protected: claims, capture markers, URLs.
- Adapter count resolved by operator during review: page says "9 harnesses, 8 adapters, one CLI core"; README unchanged.

## R3 Design direction (confidence: medium)
- `ui-ux-pro-max --design-system` returned "FAQ/Documentation Landing" + near-black OLED palette + IBM Plex/JetBrains. It matches the incumbent page — evidence that the category default is the trap, not a usable direction.
- Reframe (out-of-the-box): the audience's real world is not a terminal but a **chain of custody**: envelopes, ledgers, seals, witness marks and exhibit labels. Two grounded candidates emerged: double-entry audit ledger and sealed evidence pouch.
- `impeccable concept-seed` rolled index 6 (audit ledger) as assigned; operator asked to see assigned + pick (pouch) side by side before choosing. No world is promoted yet.

## R4 Interaction / accessibility (confidence: medium, code read, not yet rendered)
- Present: `focus-visible` outline, ARIA tablist with arrow/Home/End keys, polite live region that autoplay deliberately does not overwrite, reduced-motion gate for 3D and GSAP, disabled states on journey buttons.
- Risks to verify in browser: contrast of `--dim` on `--panel`, 1024–980px jump where the 3D scene disappears, 375px reflow of ledger/adapter code blocks, focus visibility against tinted surfaces, autoplay pause on keyboard focus.

## R5 Verification tooling (confidence: high)
- `/usr/bin/google-chrome` present; headless screenshots verified on this machine. `impeccable` CLI available with `detect`, `shot`, `first-viewport`. No Playwright MCP connected; use browser-qa fallback flow with direct Chrome screenshots plus axe if installable without new deps.

## R6 Information architecture (confidence: high, operator answer)
- Three audience paths currently sit in section 02, below the hero. Operator wants all three equal and ready after the first viewport → they must be visible in the first viewport in both variants, without changing their URLs or anchor names.

## R7 Hard constraints (confidence: high)
- No new runtime dependencies; no external Go modules. Preserve all capture markers, section IDs, link targets and the claim strings asserted by `ux-regressions.test.ts`. Working tree already has unrelated uncommitted Go/docs changes — touch UI files only.
