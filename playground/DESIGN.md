# AgentID landing (v3) — design spec

Portable brand/page spec for `playground/index.html` + `src/style.css` + `src/main.ts`.
Read this before touching the page. Polish passes update this file when tokens change.

**Page job:** convert reader to first install + verified denial receipt.
Sections: hero → problem → mechanism → cage → proof → limits → try (ends on install/run/verify).

## Tokens (canonical)

`style.css` has an early `:root` (line 1) fully overridden by the canonical
`:root` at line 376 — these later values win the cascade:

| Token | Value | | Token | Value |
|---|---|---|---|---|
| `--bg` | `#121A1F` | | `--muted` | `#9DAFB6` |
| `--panel` | `#1A252B` | | `--dim-2` | `#7E949D` |
| `--panel-2` | `#223038` | | `--accent` / `--amber` | `#E6B667` |
| `--line` | `#33444D` | | `--green` | `#63C79F` |
| `--line-2` | `#536B76` | | `--red` | `#E8796B` |
| `--ink` | `#E8F0F2` | | `--blue` | `#7FB0C9` |
| `--dim` | `#9DAFB6` | | `--code-bg` | `#0E1519` |

Squared world: border-radius `0` on cards/panes/code (canonical overrides);
1px `--line-2` borders; amber left-rule on receipt pane / handoff line.

Measured contrast (WCAG ratio, computed from hex): `--dim`/`--muted`
`#9DAFB6` = **7.74:1 on `--bg`, 6.88:1 on `--panel`, 8.11:1 on `--code-bg`**
(body-text Floor ≥4.5:1 passes on all three). `--ink` 15.23/13.53/15.95:1;
`--accent` 9.43/8.38/9.87:1 on bg/panel/code-bg. `--dim-2` is 4.92:1 on
`--panel` (its actual surfaces) — do not place it on `--panel-2` (4.27:1).

## Type

- Body: `"IBM Plex Sans", -apple-system, …sans-serif`, line-height 1.55.
- Mono: `"JetBrains Mono", ui-monospace, monospace` — code blocks, nav, meta, labels.
- `h1`: `clamp(2.4rem, 4.4vw, 3.9rem)`, lh 1.04, ls −0.045em, 700, balance.
- `h2`: `clamp(1.75rem, 2.5vw, 2.35rem)`, lh 1.16, ls −0.03em, 650, balance.
- `.lead` 1rem/1.7 `--dim`; `.sub` 1.05rem/1.65; section numbers `.sec-num`
  boxed 2rem `--line-2` squares in accent mono .68rem.
- Taxonomy labels are mono uppercase tracked (`.receipt-k` .16em amber,
  `.cap-pill` .1em tracking, renders as-written case) — see nav decision below.
- Per-section padding overrides exist (style.css section rules); check there
  before assuming the 5.5rem default. Proof-section command blocks:
  `#qs-cmd`, `#qs-verify-cmd`, `#rerun-cmd` (index.html proof beats).

## Layout / spacing

- `.wrap` / header / hero: max-width **1160px**, side padding **1.5rem**.
- `section`: padding **5.5rem 0**, `scroll-margin-top: 4.5rem` (fixed header).
- Hero split: `grid-template-columns: minmax(0,1fr) minmax(480px,1.05fr)`,
  gap 2.5rem, padding-top 8rem; single column ≤980px.
- Breakpoints: **980px** (nav→Menu details, grids→1col), **560px** (phone rules).
- Focus: `:focus-visible` 2px `--accent` outline, offset 3px (all interactive).
- Reduced motion: global `@media (prefers-reduced-motion: reduce)` collapses
  animation/transition durations — new motion must ship a static path.

## Component inventory

- **Header** `#site-header` / `.hbar`: logo, primary `nav`, `.mobile-nav`
  (details/summary Menu, ≤980px), `.gh-btn` (v2 ↗, GitHub ↗).
- **Hero** `.hero-split`: `.hero-copy` (h1, `.sub`, `.hero-install`,
  `.hero-microcopy`, `.verify-link`) + `.hero-right` + `.hero-category` footer line.
- **Receipt pane** `.receipt-pane`: `.receipt-k` (DENIED BEFORE EXECUTION),
  `.receipt-reason`, `.receipt-meta` rows, `.receipt-id` (the `receipt rcp_…`
  line), `.receipt-link`; sibling `.cage-note.residuals-strip` below in hero.
- **Capture/install blocks**: `.quickstart-bar` (label + `.copy-btn`
  `data-copy-source`) followed by `pre.quickstart` — real command text,
  never restyled into new claims. IDs: `#hero-install-code`, `#try-brew-code`,
  `#installer-code`, `#source-code`; capture panes `.mini-term`
  `#quickstart-capture`, `#qs-verify-capture`, `#second-verifier-capture`.
- **Mechanism steps** `.mech-grid` (5 cols → 1 col ≤980px) / `.mech-step`
  with mono number, h3, p, `.step-note`; `.hooks-table` before/with table.
- **Cage** `.cage-svg-wrap` (`.cage-svg` viewBox 800×480; ≤560px wrapper
  scrolls, svg min-width 560px), `.beats-strip`/`.cap-pill`,
  `.residuals-strip` (dashed amber) bounding the claim.
- **Limits** `.limits-list`, `.cross-ref`, `.change-band`.
- **Try ladder** `.ladder-rung` (Brew / Signed installer / Source) +
  `.firstrun-steps` ordered list; page ends on install-run-verify action.
- **Footer** `.site-footer`/`.footer-grid` (Docs, Project, Versions).

## Voice / frozen boundaries

- **Frozen copy**: founder-approved strings in `index.html` are untouchable
  without signoff. Polish may change classes/attributes/CSS/behaviour only —
  never claim wording, numbers, or capture text. Capture blocks between
  `<!-- *_START -->`/`<!-- *_END -->` markers are regenerated from the CLI
  at build; do not hand-edit their contents.
- Honesty labels stay attached to claims (signer outage = unsigned, labelled;
  kernel-silent denials unreceipted; unwired paths uncovered). `docs/LIMITATIONS.md`
  is the limitation register; `scripts/check-claims.sh` gates claim wording.
- Polish invents zero facts: no new claims, numbers, logos, testimonials.

## Polish gates (frontend-polisher protocol)

- **Floor (P0, blocks):** contrast body ≥4.5:1 / meta ≥3:1 measured per
  surface; visible focus + keyboard path; `prefers-reduced-motion` path;
  phone layout works (no page h-scroll, no clipped targets); no invented facts.
- **Reflex (P1/P2):** eyebrow/tracked-caps/one-coloured-word tells, nested
  cards, icon tiles, gradient washes — fix by default, or override ONE item
  with a recorded reason (below).
- **Finish (P3):** spacing drift, orphan wraps, mid-token breaks, missing
  copied-feedback. Smallest measured diffs, stated as old→new px/rem.
- Verify in a real browser at **1440 / 768 / 390** before/after; phone is a
  hard gate. `npx impeccable detect`, `npm test --prefix playground`,
  `npm run typecheck --prefix playground`, `bash scripts/check-claims.sh`.

## Recorded decisions (Polish Pass #1, 2027-01-01)

- **Copy feedback (Finish):** `.copy-btn` transition `color .15s,
  border-color .15s` (≤150ms; reduced-motion rule collapses it). On success
  the label swaps to `copied ✓` for **1200ms** (was `copied`, 1400ms) with
  class `.copied`, plus a visually-hidden `aria-live="polite"` announcer
  (`Copied to clipboard.`). Failure path keeps the `select` label.
- **Receipt-id orphan (Finish):** at 1440 the 76-char line at `.78rem`
  emitted ~569px against ~495px pane content, leaving a 2-char orphan
  (`c1`/`0a`). `.receipt-id` is now `.69rem` (11.04px — at the detector's
  11px floor; ~503px), compensated by measured width: hero gap
  `3rem → 2.5rem` (right column 545px → ~549px) and receipt-pane side
  padding `1.4rem → 1rem` (content ~495px → ~512px), so the id fits one
  line at 1440/768 and wraps via retained `overflow-wrap: anywhere` at 390.
  `text-wrap: balance` was trialled and measured ineffective in Chrome
  here — removed. Hero column is `minmax(480px,1.05fr)`, `.receipt-pane`
  has `min-width: 0`.
- **Install-block wrap (Finish):** `#hero-install-code`, `#try-brew-code`,
  `#installer-code`, `#source-code` get `white-space: pre-wrap;
  overflow-wrap: anywhere` at **all** widths (was: hero-only + ≤560px media
  query; `#try` brew inner-scrolled at 768). Copy text/DOM unchanged.
  `overflow-wrap: break-word` was trialled for segment-preferred breaks and
  measured byte-identical breaks in Chrome (fill-breaks incl. a `.rb` tail
  at 390 remain) — `anywhere` kept per brief; `.rb` tail is logged P3 debt.
- **Nav tracked caps (Reflex — kept with reason):** `nav { letter-spacing:
  .1em; uppercase; JetBrains Mono .85rem }` stays. Rationale: primary nav
  items are short taxonomy labels (Why/Mechanism/Cage/Proof/Limits/Try) in
  the same mono-caps label voice as `.receipt-k`/`.cap-pill`/`.sec-num`
  across the page; the 1440/768 screenshots show no collision or wrap
  (nav is hidden ≤980px, replaced by Menu), and `impeccable detect` itself
  reserves wide tracking for exactly "short uppercase labels". Reducing nav
  alone would add a third tracking value without fixing a measured defect.
  This is the one recorded Reflex override for this page.
