# Findings (2026-01-02)

## Reference tokens (verified in /tmp/opencode/agntid-ref/5eced499f1244d83.css .dark block)
| Token | hsl | computed hex |
|---|---|---|
| background | 216 17% 5.5% | #0C0E10 |
| card | 220 14% 8% | #121317 |
| foreground | 210 7% 96% | #F4F5F6 |
| muted-foreground | 214 8% 59% | #8E959F |
| border | 213 15% 15% | #21262C |
| accent | 158 60% 56% | #4BD2A1 |
| accent-foreground | 220 25% 8% | #0F131A |
| secondary/muted | 216 14% 13% | #1D2026 |
| destructive | 0 72% 55% | #DF3A3A |
| radius | .75rem | — |

Contrast (computed): muted-fg on bg 6.40:1, on card 6.14:1; fg on bg 17.72:1; accent on bg 10.16:1; accent-fg on accent 9.78:1. All ≥ AA body floor.

## Fonts (playground/public/fonts/, untracked, filenames kept)
- `0c89a48fa5027cee-s.p.4564287c.woff2` — Space Grotesk variable, wght 300–700 (reference declares 500/600/700 faces on this file).
- `83afe278b6a6bb3c-s.p.db206357.woff2` — Inter variable, wght 100–900.
- `70bc3e132a0a741e-s.p.15008bfb.woff2` — JetBrains Mono variable, wght 100–800.

## Current page/test constraints
- ux-regressions.test.ts pins `<h1>${H1}</h1>` contiguous, theme-color #121A1F, "Verify a receipt offline.", hero section string `<section class="hero-split" id="top">`, `class="hero-copy"` before receipt-pane, props before hero-install, all captures + claim strings.
- proof.test.ts pins `<h1>${H1_NEW}</h1>`, normalised H1 equality (span-safe: tags→space, whitespace collapsed), `class="btn primary" href="#proof"` exact, cust-formula-token ×4, QS equality ×3.
- check-ux-regressions.sh greps style.css for `--bg: #121A1F;` + body gradient line → append-only scoped layer required.
- normalised() helpers replace tags with space then collapse whitespace and strip space before punctuation — mint spans keep normalised H1 identical, but raw `indexOf(full H1)` ordering pins need fragment searches.
- main.ts depends only on #site-header, [data-copy-source], .mobile-nav — hero restructure must keep those hooks (capture ids unchanged).
- sync script replaces marker bodies by regex and the pane receipt id via `>receipt rcp_…<` pattern — pane markup must keep that exact text shape.
