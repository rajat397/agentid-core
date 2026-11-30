# PROGRAM STATE — agentid-core

Updated: 2026-11-30

> Canonical cross-repo program state lives in `/home/rajat/agent-identity/docs/PROGRAM-STATE.md`. This file retains the historical UI/UX task record below.

## Current task
Gateway proof/export contract: DONE in `docs/partner/gateway-proof-export.md` with contract test in `internal/agentid/gateway_artifact_test.go`; adversarial PASS with no P0/P1; not externally published. Canonical cross-repo state is in `agent-identity/docs/PROGRAM-STATE.md`.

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
