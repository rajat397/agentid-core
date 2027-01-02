# AgntID presentation reskin — research plan (2026-01-02)

## Task (three-pointer)
- Task: rebuild AgentID main + proof pages in the exact AgntID (agntid.ai) presentation system; content/claims unchanged.
- Why: founder wants presentation parity with the reference site; current squared amber world is being replaced on these two pages only.
- Result planned: scoped agn token layer + fonts, restructured main hero, proof hero mint span, tests/screenshots/record.

## Limiting factors (found first)
1. Shared `style.css` serves compare/glossary/tools/customers pages — reskin must be scoped (`body[data-theme="agnt"]` token remap) so old classes/pages keep working.
2. Hard test pins: ux-regressions + proof.test pin exact H1 strings, hero order, logo-less header links, QS captures, formula tokens. Hero restructure requires surgical pin updates (normalised H1), never capture/claim pins.
3. Font files are variable woff2 subsets already in `playground/public/fonts/` (untracked); depth-relative `@font-face` per page (main `fonts/`, proof `../fonts/`).
4. `scripts/check-ux-regressions.sh` requires old canonical substrings (`--bg: #121A1F;`, body grid gradient) to remain in style.css — satisfied by appending, not replacing.

## Assumption ledger
- KNOWN: reference tokens from live CSS in `/tmp/opencode/agntid-ref/` (dark :root block verified: bg 216 17% 5.5%, card 220 14% 8%, fg 210 7% 96%, muted-fg 214 8% 59%, border 213 15% 15%, accent 158 60% 56%, accent-fg 220 25% 8%, radius .75rem).
- KNOWN: font files are variable fonts (Space Grotesk wght 300–700, Inter 100–900, JetBrains Mono 100–800) — same files the reference @font-face rules point at.
- KNOWN: contrast of muted-fg on bg = 6.40:1, on card = 6.14:1 (computed); accent on bg 10.16:1 — AA floor passes.
- ASSUMED (brief-resolved): main hero mint span is on "scoped authority," only; primary CTA scrolls to #try; secondary ghost → #proof. If wrong, only the span/CTA markup changes.
- ASSUMED: proof hero keeps its two-column film layout (brief: "film unchanged"); centering applies to main hero only.
- DEFERRED: committing the untracked font files (parent publishes); compare/glossary/tools reskin (explicitly out of scope).

## Verification plan
RED pins → GREEN; sync both OUTs to temp; npm test; typecheck; claims; ux guards; CTA script; impeccable detect (file+URL); build+serve; Chrome screenshots 1440/768/390 vs reference; adversarial review.
