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
  boxed 2rem `--line-2` squares in accent mono .75rem (12px, pass #2).
- Taxonomy labels are mono uppercase at one tracking value `.02em`
  (`.receipt-k` amber stamp, nav links; `.cap-pill` renders as-written
  case; pass #4 — see ledger) — case kept, tracking normalized.
- Per-section padding overrides exist (style.css section rules); check there
  before assuming the `var(--section-pad)` default (6rem = 96px, pass #4).
  Proof-section command blocks:
  `#qs-cmd`, `#qs-verify-cmd`, `#rerun-cmd` (index.html proof beats).

## Layout / spacing

- `.wrap` / header / hero: max-width **1160px**, side padding **1.5rem**.
- `section`: padding **6rem 0** (`var(--section-pad)`, 96px, pass #4),
  `scroll-margin-top: 4.5rem` (fixed header).
- Hero split: `grid-template-columns: minmax(0,1fr) minmax(480px,1.05fr)`,
  gap 2.5rem, padding-top 8rem; single column ≤980px. Clamp-band minimums
  (pass #3): `minmax(520px,1.05fr)` at 1000–1049.99px and
  `minmax(548px,1.05fr)` at 1050–1180px keep the receipt id's wrap clean
  in the two-column band (see pass #3 ledger below).
- Breakpoints: **980px** (nav→Menu details, grids→1col), **560px** (phone rules).
- Focus: `:focus-visible` 2px `--accent` outline, offset 3px (all
  interactive, incl. summary/[tabindex]/scroll wraps, pass #4);
  `overflow-x: clip` on html+body (pass #4).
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
- Polish invents zero facts: no new claims, numbers, or logos; no testimonials.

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
- **Nav tracked caps (Reflex — kept with reason; SUPERSEDED by pass #4: tracking normalized to .02em, see pass #4 ledger):** `nav { letter-spacing:
  .1em; uppercase; JetBrains Mono .85rem }` stays. Rationale: primary nav
  items are short taxonomy labels (Why/Mechanism/Cage/Proof/Limits/Try) in
  the same mono-caps label voice as `.receipt-k`/`.cap-pill`/`.sec-num`
  across the page; the 1440/768 screenshots show no collision or wrap
  (nav is hidden ≤980px, replaced by Menu), and `impeccable detect` itself
  reserves wide tracking for exactly "short uppercase labels". Reducing nav
  alone would add a third tracking value without fixing a measured defect.
  This is the one recorded Reflex override for this page.

## Recorded decisions (Polish Pass #2, 2027-01-01)

- **Dimension chosen: type rhythm / legibility** (one-dimension rule). Why,
  by evidence: `npx impeccable detect playground/index.html` returned the
  page's only *failures* in this dimension — 3× `[wide-tracking]`
  letter-spacing .10em on the sentence-length `.cap-pill` spans
  (index.html:174–176) — plus 6× advisory `[undersized-ui-text]` 10.88px
  `.sec-num` ("01"–"06", below the detector's 11px functional-text floor).
  Rejected dimensions, measured: hero composition — fresh 1440/1100/768/390
  screenshots all render headline + receipt proof + install in the first
  viewport (1100px clamp band works: two columns, receipt wraps, no clip);
  section rhythm — one uniform 5.5rem pad across live sections (the
  `#system/#moat/...` overrides at style.css:580 name retired v2 ids, so no
  live drift); motion — no frozen motion slot in copy to honour, and
  motion-and-media.md bars decorative filler, so no animation was added.
- **`.sec-num` size (Finish legibility):** `font-size: 0.68rem → 0.75rem`
  (10.88px → 12px, +1.12px) at style.css:459 (canonical rule). `.75rem` is
  the existing label ramp value (`.receipt-k`, `.cap-pill`), so no new token
  is minted; the 2rem (32px) box is unchanged — two mono digits at 12px
  (~14.4px wide) still sit well inside it. Contrast unchanged: accent
  `#E6B667` on `--bg` = 9.43:1 (meta Floor ≥3:1).
- **`.cap-pill` tracking (Reflex):** `letter-spacing: .1em → .04em` at
  style.css:288. The four cage pills render as-written sentence case
  ("Listed execution only (signed token)" etc.), i.e. body-length text, not
  short uppercase labels. Measured refinement: a first trial at `.05em`
  still flagged `[wide-tracking]` ×3 — the detector fires at ≥.05em despite
  its "above 0.05em" message — so `.04em` is the smallest value that clears
  the measured failure while keeping some label tracking. Widest pill
  shrinks by ~26px (36 chars × 12px × .06em reduction); no pill wraps or
  clips at 1440/768/390 (verified in after screenshots).
- **Numbered section labels kept (advisory, with reason):** detector also
  flags `[numbered-section-labels]` ×6. Kept deliberately: 01–06 is real
  sequential taxonomy for this page's argument (problem → mechanism → cage
  → proof → limits → try, mirroring nav order), the same class of reason as
  the nav override above — but this is a *fix-the-size* disposition, not a
  second silent override: the labels stay because they carry order, and now
  meet the 11px floor. Removing them was rejected as a redesign (> smallest
  diff) that deletes wayfinding the sec-head rule alone does not replace.
- **1100px band (first measurement):** at 1100×900 the hero's
  `minmax(480px,1.05fr)` clamp renders two columns, receipt pill wraps to
  two lines with the word `receipt` alone on line 1 (`overflow-wrap:
  anywhere`, style.css:692). No clipping, no page h-scroll — Floor holds.
  Logged P3 for a future hero pass (label orphan in clamp band); not fixed
  here (one-dimension rule).
- Detector after: 0 failures (was 3); undersized advisories 6 → 0; remaining
  advisories are the kept numbered labels above and frozen-copy em-dash
  density (flag-only, founder copy untouchable). Known P3 `.rb` 3-char
  fill-tail at 390px unchanged (pass #1 trialled `break-word`, identical
  breaks — still logged debt).
- Claims-gate repair (not a visual diff): `scripts/check-claims.sh` R5 was
  red at clean HEAD `be0d622` on the frozen-boundaries line above — its
  two-item negation missed the gate allowlist's contiguous
  no-testimonials phrase; the line now ends "…or logos; no testimonials"
  (allowlist phrase verbatim on the repaired line). Meaning unchanged;
  verified by baseline worktree run + green re-run.

## Recorded decisions (Polish Pass #3, 2027-01-01)

- **Dimension chosen: hero clamp band** (one-dimension rule). Why, by
  evidence: fresh before-shots + DOM line-rect probes at 981–1440px show
  the pane receipt line (`receipt rcp_…`, 503px wide at `.69rem`,
  style.css `.receipt-id`) wraps wherever pane content (right column
  −37px of padding/borders) falls below 503px: content 474px at 1100px
  → word `receipt` (46px) alone on line 1, id (450px) on line 2;
  content 443–448px at 1000–1050px → the id itself splits with a
  7–13px (1–2 char) tail on line 3. Rejected dimensions, measured:
  brew `.rb` tail at 390px — `text-wrap: balance` gave byte-identical
  rects at 390px and in the 500px probe, font `.82rem→.78rem` alone
  worsened it to a 1-char tail, and the font+padding combo that clears
  390px produces a 1-char tail at 375px; segment-aware breaks would
  need soft-break markup in the sync-generated capture text, which is
  frozen (out of scope this pass: scripts untouched) — so no honest
  CSS-only fix exists and the P3 stays logged. Motion: no dead surface
  in evidence (existing hover/copy feedback intact; pass #2 reason
  stands, no new evidence). Section rhythm: no drift (uniform 5.5rem;
  the retired-id overrides measured in pass #2). Detector before:
  0 failures, 7 advisories (numbered labels ×6 kept with reason,
  frozen-copy em-dash density flag-only). Nav `.1em` override: no new
  evidence, kept.
- **Clamp-band minimums (Finish, hero):** two media blocks appended at
  style.css EOF. `(min-width:1050px) and (max-width:1180px)`:
  right column `minmax(480px,1.05fr) → minmax(548px,1.05fr)` — pane
  content 474px → 511px at 1100px (≥503px text, receipt is one line),
  left column ~486px → ~449px at 1100px, ~462px → ~399px at 1050px
  (left-column figures assume a 15px classic scrollbar; receipt
  content widths are min-bound and unaffected); the
  hero install block breaks clean (2 lines at 1100px, 3 lines with no
  orphan at 1050px). `(min-width:1000px) and (max-width:1049.99px)`:
  `minmax(520px,1.05fr)` — content 443px → 483px at 1000px, so the
  450px id fits its own line (receipt becomes a clean two-line
  label/id stack; the 1–2 char tail is gone), left column 417px →
  377px. Trials rejected with measurements: `text-wrap: balance`
  (identical line rects at 1100/1050/1000/981px), a single
  `minmax(548px,…)` tier across 981–1180px (install block gains a
  1-char `b` tail at 1000px and a 2-char `rb` tail at 981px — the
  defect moves columns), and any `.receipt-id` shrink below `.69rem`
  (already at the 11px detector floor pass #2 defended).
- **Residuals logged:** at 981–999px the baseline wrap remains
  (content 443px; receipt 3 lines, 13px tail) — below 1000px the left
  column would fall under ~360px and the install/microcopy wraps
  degrade faster than the receipt improves. Brew `.rb` 3-char tail at
  390px (hero + Try blocks) unchanged, still P3 debt. Boundary steps
  at 1000px/1050px are resize-only pops within the band (the 548px
  min stops binding ≈1158px, so no pop at 1180px).
- **After:** probe lines 1 at 1050/1100/1150/1180px, clean 2 at
  1000/1040px, unchanged at ≥1200px and ≤980px; 1440/768/390
  screenshots byte-identical to before (band rules do not reach those
  widths); detector 0 failures, advisories unchanged (7). Phone
  layout, focus, contrast surfaces, reduced-motion path: untouched.
  `npm test --prefix playground` 17/17, typecheck clean,
  `check-claims.sh` green after rewording the new CSS comment (R6
  flags the word in its header).

## Recorded decisions (Polish Pass #4, 2027-01-01)

- **Dimension chosen: global type + spacing rhythm** (one-dimension rule),
  plus a Floor bundle fixed first per gates (below). Why, by evidence:
  DOM probes (playwright, real Tab focus) + mined brand bars. Label
  tracking measured 3–16x the lab bar: nav .1em (1.36px at 13.6px),
  receipt stamp .16em (1.92px at 12px), cage pills .04em (0.48px) —
  against Anthropic label-mono +0.13px at 13px, Linear eyebrow +0.4px
  at 13px, Vercel caption-mono 0 (sources/awesome-design-md/design-md/
  {anthropic,linear.app,vercel}/DESIGN.md; bar only, tokens not copied),
  and hallmark gate 67 (fails past .03em at <=15px). Section pad
  measured 88px against the 96px section token in two of three bars
  (Vercel band 64–96px). Rejected dimensions, measured: hero — at
  1280x800 headline/lede/install/pane all fit (verify-link bottom
  779px < 800), clamp band holds (receipt 1 line at 1100px), only
  borderlines remain (next section at y941 vs 900 window; column
  centres 61.5px vs 60px guide) — recorded P2, no padding churn;
  motion — copy feedback probed working (`copied ✓` + live region,
  reverts at 1200ms); media — cage diagram labels render clean.
- **Floor bundle (style.css only):** focus — Tab probe showed the
  mobile Menu summary, cage diagram wrap and hooks-table wrap falling
  back to a 1px UA outline in rgb(16,16,16) on --bg (invisible); the
  :focus-visible rule covered a/button/input only. Added a second
  rule for summary/[tabindex]/.hooks-table-wrap with the same 2px
  --accent outline (split form keeps the substring pinned by
  scripts/check-ux-regressions.sh verbatim; script untouched).
  Overflow — html/body now `overflow-x: clip` (was visible/hidden);
  probe: no page h-scroll at any width before or after, hero rects
  identical. Contrast for touched classes recomputed from hex:
  nav --dim on --bg 7.74:1, stamp --amber on --panel 8.38:1, pills
  --dim on --bg 7.74:1, focus ring --accent on --bg 9.43:1.
- **Label tracking token (type):** nav, .receipt-k and .cap-pill
  letter-spacing -> .02em (one value; below hallmark .03em and the
  detector's >=.05em firing point). Measured: nav ls 1.36px->0.272px,
  nav block 414px->381px at 1440; stamp 1.92px->0.24px; pill
  0.48px->0.24px. Uppercase mono case kept: stamp and nav are
  taxonomy in the terminal material (Anthropic label-mono is
  uppercase mono too); this supersedes the pass #1 tracking
  half-override — case/mono stand, tracking now sits in-bar. Card
  numerals (.value-card/.mech-step .mono at .06em) skipped: two-char
  strings, ~1px effect, no measured harm.
- **Section pad (spacing):** --section-pad 5.5rem->6rem (88px->96px)
  and the base section rule now consumes the token (padding:
  var(--section-pad) 0); #proof already consumed it. Hero padding
  overrides unaffected (hero rects probed identical before/after).
- **Residuals logged:** hero word count 129 vs hallmark ~80/screen
  guide — install + receipt proof in first viewport is the job and
  the words are frozen, so recorded waiver, founder flag only;
  h2 renders 36px at 1440 (hallmark guide 40px) inside the mined
  32–42px lab envelope — kept; brew .rb tail at 390px and 981–999px
  receipt wrap unchanged (pass #3 measurements stand); dead v2-era
  CSS (snapshots carry own assets) + literal hexes past the token
  block inventoried for a separate cascade-audited cleanup;
  em-dash density (44) and mid-dot meta strings are frozen copy —
  flag-only. Detector after: 0 failures, 7 advisories (unchanged —
  the detector exempts short uppercase labels; the delta is the
  measured px/bar alignment above). `npm test --prefix playground`
  17/17, typecheck clean, check-claims green, ux guards green.

## Customers page (/customers, 2027-01-02)

Second Vite MPA entry (`customers/index.html`, input object in
`vite.config.ts` per ADR-C1; base `./` retained, contingency ADR-C6).
Shared `main.ts`/`style.css` via the tech head pattern; zero main.ts
changes. All customer-only styling is `cust-*` appended at the end of
`style.css` (squared world: 0 radius, 1px `--line-2` borders, amber
taxonomy stamps). Sections S1–S7 (`#top #envelope #proof #fence
#why-now #scoreboard #partner`) reuse `.hero-split`, `.sec-head`,
`.mech-grid`, `.hooks-table`, `.residuals-strip`, `.cage-svg-wrap`.

- S1 video: `controls playsinline preload=metadata`, poster
  `../media/scenario-01/poster.png`, no autoplay; chip inside frame.
  Reduced-motion/noscript fallback (`.cust-fallbacks`): 3 stepped
  frames with identical captions + transcript
  `#scenario01-transcript` (cleaned session.log; the video carries
  `aria-describedby` to it). The transcript holds the scenario's own
  receipts summary line, so the sync count-scan and the customers
  test strip the transcript element in addition to the QS markers
  before scanning for counts outside markers.
- G-MEDIA-1 re-record (2027-01-01T21:09:16Z): 3-call sequence
  restored in `intent-work/scenario-media/01-git-mcp/demo.sh`
  (git_status, git_add .env, git_commit "wip by agent"; `stty -onlcr`
  so scenariocapture's sanitizer keeps CRLF lines). Founder-approved
  deviation (2027-01-02): re-recorded on the current HEAD binary
  (`dd43057-dirty`, `agentid dev (go)`, sha256 `28c741ea…` — rebuilt
  byte-identical) instead of v0.4.0, and the denial reason amended
  on-page to the current verbatim string
  `blocked: denied_no_matching_permission` (superseding the frozen
  v0.4.0 `blocked: action/system not permitted by delegation`).
  Demo mandate adapted to `agentid-mandate/v1` in the /tmp demo env
  only; call sequence unchanged. New per-run receipt ids (prefixes
  shown on page): status `rcp_4542012a…`, add `rcp_b2882de3…`,
  commit `rcp_1ca02e49…`; seed `d132505`. Assets verbatim in
  `playground/public/media/scenario-01/` (replay.mp4 sha256
  `369908a4…`, poster/frame-last `8555fe16…`, frame-middle
  `008851d5…`, frame-first re-extracted at an informative timestamp
  `e72435bf…`).
- QS captures: one sync run writes the same verify body to tech
  `QS_VERIFY_CAPTURE`, customers S1 `QS_VERIFY_CAPTURE`, and S3
  `QS_VERIFY_CAPTURE_B`; bodies byte-equal + VERIFIED + no counts
  outside markers (fail-loud in `scripts/sync-playground-captures.sh`).
- CTA gate (supersedes mailto placeholder, founder decision 2027-01-02):
  S7 primary CTA links to GitHub Discussions
  (`https://github.com/rajat397/agentid-core/discussions`, enabled on the
  repo 2027-01-02) with public-posting guidance (tool class only, no
  secrets/payloads); `scripts/check-customers-cta.sh` fails on leftover
  `PARTNER_EMAIL_TBD`, any `mailto:`, or CTA count ≠ 1.
- Tech cross-links: exactly two relative `customers/` "For teams"
  links (desktop header nav + footer), no versions strings added.
- pages.yml `mv` steps retained intentionally: Vite MPA emits
  `*.build.html` names, so dist files are moved to `index.html`.
- Hero amendment (founder-approved 2027-01-02, #1 number-led; subject
  softened same day on adversarial re-review — studied population is
  Claude Code developers in public SWE-chat, inferred edit requests):
  S1 H1 amended to "Developers approved 96.5% of 12,693 edit requests."
  with the mono source note directly beneath it ("96.5% of 12,693
  inferred edit requests drew no refusal; median wait 10.4s —
  arXiv:2612.36092, Dec 2026 (see Why now).") and sub amended to
  "AgentID replaces per-call approval with signed, scoped, expiring
  mandates enforced outside the agent. Out-of-scope calls are denied;
  brokered keys never enter the agent; receipts verify offline."
  (meta/og/twitter descriptions follow the new sub; the old H1 line
  remains only in `<title>`/footer tagline — tests pin NOT-old scoped
  to `<h1>`.) The 96.5%/12,693/10.4s figures are the Why-now arXiv
  market evidence with its unknowns, not AgentID results. Eyebrow,
  proof rows, verify strip, category line and synthetic labels
  unchanged.
- Agenttape film replaces the toy replay in S1 (2027-01-02): staged at
  `intent-work/agentid-customers-film/stage.html` — a display replay
  over the recorded Scenario-01 data (labelled "recorded run / not
  live execution" on the page; buttons reveal recorded cards, and the
  download button emits the real denied receipt JSON from
  `/tmp/opencode/gitdemo/evidence-run-3call/receipts.jsonl`). Shipped
  assets in `public/media/scenario-01/`: `film.mp4` (h264+aac
  1280×720, 89.76s, 2,028,098 bytes, sha256
  `327832cca9c847d3a07d013ef24a11198ec886aae550599477f3da2f5a9bcad8`),
  `film.vtt` (captions track, default off; controls on, no autoplay;
  sha256 `341f4218397b3df927d41c41c67500e4f91b7634e3f23af691f9efad4dd916af`),
  `film-poster.png` (re-extracted 2027-01-02 at 44s — DENIED receipt frame, sha256
  `2b797b1ee229043755a16f2743e99d3d9929a3c2cc456e52fc975806c6750894`, 177355B; supersedes the 87.5s verify-screen frame).
  Magenta-tail fix (re-recorded 2027-01-02, never trimmed): the
  original headed run held agenttape's end sync-flash (#ff00ff)
  88.12–105.76s (17.60s; last narration ended 87.81s). Recorder
  mechanics (agenttape `record.mjs`): `flashEnd` adds the magenta
  div, sleeps 500ms and never removes it, then video
  finalization/close runs with magenta still on screen — tail
  length is finalize time, and there is no stop/end option.
  Re-recorded with the supported `--headless --captions --verify
  --viewport 1280x720` on the identical stage/actions/narration:
  end flash 87.76–89.72s (1.96s magenta; flash-to-EOF 2.00s), last
  narration ends 87.447s, so total = narration end + 2.31s. The
  0.31s above a ≤2.00s total is the recorder's hardcoded +300ms
  hold padding before `flashEnd` (`record.mjs:318`), not a held
  flash; a second genuine attempt hit the same floor (1.96s
  magenta, +2.32s) — both attempts logged in
  `intent-work/agentid-customers-film/iterations.md`, attempt 1
  shipped. Poster is the last content frame (the literal final
  frames are the 1.96s end flash). Manifest
  `intent-work/agentid-customers-film/film.agenttape.json` (also
  embedded in the mp4); check verdict verbatim:
  `{"contract": 1, "ok": true, "command": "check", "pass": true, "hash": "pass", "problems": [], "marks": [8 × {"status": "pass"}]}` (exit 0;
  record-time OCR verify also 8/8 pass; voiceQuality warnings
  81 wpm reported in the intent-work notes). Mandate
  agent deviation: the brief parenthetical said `quickstart-agent`;
  the recorded scenario bundle and receipts say `repo-researcher`
  (`quickstart-agent` is the separate quickstart bundle) — stage and
  narration use the recorded value. Supersession extended: the
  current-recording denial reason `blocked:
  denied_no_matching_permission` and ids `rcp_4542012a…` /
  `rcp_b2882de3…` / `rcp_1ca02e49…` with seed `d132505` are unchanged
  by the film (it displays the same 2027-01-01 run); only the media
  rendering supersedes the toy replay. Stepped-frame fallback and
  transcript unchanged.
- VC-review rebuild (founder approved 2027-01-02; hero stack replaced,
  order changed, broker frame, money illustrative): section order is
  now S1 hero → S2 proof/break-it → S3 envelope → S4 why-now → S5 fence
  → S6 scoreboard → S7 partner (`#top #proof #envelope #why-now
  #fence #scoreboard #partner` ids unchanged; sec-num chips renumbered
  01–06, hero unnumbered; header nav and footer Product column
  reordered to match). Hero: eyebrow removed; H1 replaced with the
  signed-mandate denial line; sub replaced with the per-call
  checked-against-the-mandate line (meta/og/twitter descriptions
  follow the new sub); two mono proof chips under the sub (arXiv
  96.5%/12,693/10.4s, Dec 2026, linking to `#why-now`; Apiiro 1,122 of
  104,185, collected Nov 2026); primary `btn` "Verify the sample
  receipt" → `#proof` plus text link "Run the quickstart instead" →
  `../#try` (old ghost pair removed); category line reframed as the
  authority broker between agents and systems. Film, proof rows,
  verify strip, captions and synthetic labels unchanged. Break-it:
  frame-2 `git_add` gated-by-mandate caption appended; latency line
  moved under the proves/does-not-prove table (verbatim); illustrative
  money card added after the frames (chip "ILLUSTRATIVE — not a
  recorded run", USD amounts only, no receipt ids, recorded
  refund-action demo not yet shipped). Envelope subhead compressed,
  composite honesty moved to a footnote under the card. Fence gains a
  relevance-gate line under its dek. Scoreboard is earned-first
  (witnessed denies, latency, cage) followed by a "None yet — the
  pilot earns these" group row over the unchanged none-yet rows.
  Partner gains the what-happens-next line under the Discussions
  guidance. This bullet supersedes the hero-amendment bullet above
  for hero copy and section order.
- Formula strip (polish pass #5, 2027-01-02; competitor-teardown
  adopt #2): S1 gains one mono line directly under the sub and
  above the proof chips — four `cust-formula-token` spans reading
  "Signed mandate + Routed action → Allow / Deny + receipt"
  (operators as plain text between tokens; `Routed action` keeps
  the routed qualifier — no bare-action wording, no new claim).
  Placed above the chips on measured fold evidence at 1440x900:
  before, film top y=128px, category line y=1173px (already below
  the 900px fold), hero-copy 608.8px vs hero-right 612.2px; after,
  strip is one 30.3px line at y=526px, hero-copy 653.5px (+44.7px
  = margin-top .9rem + 30.3px token row), film top y=149px (grid
  centers the shorter right column, +20.6px), category line
  y=1214px (+41.2px; already below fold before). Under-chips
  placement adds identical height in the same column, so the fold
  trade is placement-neutral; above-chips keeps the competitor
  reading order (formula compresses the sub before evidence).
  At 390px the strip wraps to two lines (66.2px); no page h-scroll
  at 1440/768/390. Static (no new motion); token text `--dim` on
  `--panel` 6.88:1, operators `--dim` on `--bg` 7.74:1 (contrast
  table above). Pinned in `customers.test.ts` (exact text once,
  4 tokens, H1 < sub < strip < chips); H1/sub/chips/film/category
  copy byte-identical.

## Compare pilot (/compare/agentid-vs-iam, 2027-01-02)

Third Vite MPA entry (`compare/agentid-vs-iam/index.html`, input
`compare` in `vite.config.ts` via `PLAYGROUND_COMPARE`, default
`compare/agentid-vs-iam/index.html`). `pages.yml` untouched this
pass: its build step sets only `PLAYGROUND_INDEX` /
`PLAYGROUND_CUSTOMERS`, and the local build proves the compare
entry emits `dist/compare/agentid-vs-iam/index.html` directly
(no `mv` step, no sync captures — sync to temp outs exit 0 with
both tracked sources untouched). Shared `main.ts`/`style.css`
via the tech head pattern; zero `main.ts`/`style.css` changes —
the page composes only existing classes (`.hero-copy`,
`.cust-formula-*`, `.cust-cards-grid`/`.cust-card`,
`.hooks-table`/`.cust-table`/`.cust-scoreboard`,
`.residuals-strip`, `.limits-list`, `.sub`, `.btn.primary`,
`.cust-text-link`, `.site-footer`). Hero is single-column
(`.hero-copy` in `.wrap`, not `.hero-split` — the spec carries
no hero-right surface).

- Meta: title as shipped; description/og/twitter = hero sub
  verbatim at **156 chars (≤160, untrimmed)** — count pinned in
  `compare.test.ts` (`META_DESC.length ≤ 160` plus exact-string
  pins). Canonical/og:url `.../compare/agentid-vs-iam/`,
  og:image the tech `og.png` (absolute).
- Copy bounds: IAM column is generic IAM on its own (no vendor
  named); AgentID column is routed paths only throughout.
  Approval binding partial, revocation expiry-structural with
  status-list revocation partial, signer-down may lose/unsigned
  the signed receipt with ML-DSA leg pending never plain valid,
  cage synthetic/local on Linux with ephemeral-runner proof
  owed at pilot — same bounds as `docs/LIMITATIONS.md`, no new
  claim. FAQ: pricing not published, no auditor acceptance
  claimed. No `<form>`, no mailto; CTAs are "Verify a bundle
  offline" → `../../customers/#proof` and exactly one
  Discussions href (tool class only guidance in FAQ + microcopy).
- Measure (measured, URL detect): long-form blocks (Where-IAM
  paragraph, residuals list, FAQ list) use the canonical `.sub`
  52ch measure. Trialled `.lead` 62ch first: URL detector exit 2
  with 3 `line-length` findings (163/166 chars full-width →
  85–90 chars at 62ch); at 52ch, **0 anti-patterns, exit 0**
  (file detect: 0 failures, 1 em-dash advisory on verbatim spec
  copy — flag-only, same class as frozen copy). The
  Doing-nothing card paragraph carries `.lead` for
  `text-wrap: pretty` only (`.cust-card p` specificity keeps
  size/colour). Phone matrix keeps `cust-table`
  anywhere-breaks (all cells visible at 390, no page h-scroll;
  dropping it clipped the third column — reverted).
- Deviations (recorded): (1) brief header shorthand read
  Technical `../`, but from `compare/agentid-vs-iam/` depth
  `../` resolves to `/compare/` (no index — a dead link); the
  shipped href is `../../` (root technical page), matching the
  logo, Customers `../../customers/`, and CTA depths. (2) The
  customers footer Compare pin lives in `compare.test.ts`, not
  `customers.test.ts` — the touch list for this pass did not
  include `customers.test.ts`; `customers/index.html` gained
  only the footer Product-column Compare link
  (`../compare/agentid-vs-iam/`).
- Factory: this is compare pilot 1 of 4 — remaining 3 compare pages
  shipped in the factory subsection below (see `docs/LIMITATIONS.md`).

## Compare factory (/compare/agentid-vs-policy-engines, /compare/agentid-vs-diy-hooks, /compare/agentid-vs-vaults, 2027-01-02)

Three further Vite MPA entries mirroring the pilot DOM/classes exactly
(same head pattern, header, single-column hero + formula strip, matrix,
does-not-prove residuals, FAQ, CTA block, footer, `main.ts`/`style.css`;
zero `main.ts`/`style.css` changes). Inputs in `vite.config.ts` use the
pilot env-override scheme: `PLAYGROUND_COMPARE_POLICY` → `comparePolicy`
(`compare/agentid-vs-policy-engines/index.html`),
`PLAYGROUND_COMPARE_DIY` → `compareDiy`
(`compare/agentid-vs-diy-hooks/index.html`),
`PLAYGROUND_COMPARE_VAULTS` → `compareVaults`
(`compare/agentid-vs-vaults/index.html`); unset env falls back to the
tracked sources, and `PLAYGROUND_COMPARE` retains the pilot entry.

- Copy source: `/home/rajat/intent-work/agentid-compare-factory/SPECS.md`
  verbatim (storyteller, founder-approved template = pilot). Meta
  description/og/twitter = hero-scope meta at **151 / 142 / 147 chars
  (≤160, untrimmed)** for policy-engines / diy-hooks / vaults — length
  pinned in `compare.test.ts` via the meta string extracted from each
  HTML file itself, plus exact-string pins. Canonical/og:url
  `.../compare/<slug>/`, og:image the tech `og.png` (absolute).
- Bounds unchanged from the pilot: alternative column is the generic
  category on its own (no vendor named or asserted); AgentID column is
  routed paths only throughout. Approval binding partial, revocation
  expiry-structural with status-list revocation partial, signer-down
  may lose/unsigned the signed receipt with ML-DSA leg pending never
  plain valid, cage synthetic/local on Linux with ephemeral-runner
  proof owed at pilot (diy-hooks cage cell ends "proof owed" per spec,
  without the at-pilot tail). FAQ: pricing not published, no auditor
  acceptance claimed. No `<form>`, no mailto; CTAs are "Verify a bundle
  offline" → `../../customers/#proof` and exactly one Discussions href
  per page (tool class only guidance in FAQ + microcopy). Matrix cells
  ≤18 words (max measured 18, the routed receipts cell).
- Structure rulings (recorded): (1) Other-options section omitted on
  all three pages — the SPECS template carries it "if any" and supplies
  no copy for pages 2–4, so no card text was invented. (2) Where-it-fits
  ids/headings follow the pilot naming pattern
  (`where-policy-engines-fits` / "Where policy engines fit",
  `where-diy-hooks-fits` / "Where DIY hooks fit", `where-vaults-fits` /
  "Where vaults fit"). (3) Does-not-prove bullets bold their first
  sentence, the pilot residuals pattern; normalised text is verbatim.
- Sibling links: every compare footer Product column now links the
  other three compare pages (`../<slug>/` from `compare/<slug>/` depth;
  labels "AgentID vs IAM", "AgentID vs policy engines",
  "AgentID vs DIY hooks", "AgentID vs vaults"), inserted between
  Customer page and License. The pilot footer gained the same three
  factory links (link list only); no page links itself. Pinned in
  `compare.test.ts` (each sibling href + label exactly once per footer,
  self href absent); pilot pins intact.
- Tests: `compare.test.ts` factory pins (pilot pins unchanged) cover
  per page title, extracted-meta ≤160, canonical/og/twitter, H1/sub/
  formula strip, Where-it-fits verbatim, matrix header + row labels +
  all 16 cells verbatim, does-not-prove bullets verbatim, FAQ ×4
  (Q1 strings per page; auditor/pricing shared verbatim from spec A),
  verify href, discussions exactly once, no form/mailto, header/footer
  + siblings, and the three Vite env inputs.

## Free tools (/tools/secret-scan, 2027-01-02)

Fourth Vite MPA entry (`tools/secret-scan/index.html`, input
`secretScan` in `vite.config.ts` via `PLAYGROUND_TOOL_SCAN`, default
`tools/secret-scan/index.html`; competitor-teardown adopt #3).
`pages.yml` is outside this pass's touch list and stays untouched —
the local build emits `dist/tools/secret-scan/index.html` directly
(deploy-workflow wiring is follow-up, same caveat class as the
compare pilot). The page loads only `src/secret-scan.ts` (not
`main.ts`), reuses the compare header/footer chrome (logo `../../`,
Technical / Customers / GitHub), and composes existing classes
(`.sub`, `.lead`, `.btn`, `.value-note`, `.residuals-strip`) plus
page-scoped `.scan-*` rules in the tool `<style>` block — zero
`style.css` changes (touch list), canonical tokens only (squared,
`--code-bg` input, `--panel` findings, `--accent`/`--amber` accents).
The scoped block adds the textarea `:focus-visible` ring (the global
rule covers a/button/input only) and a `--dim` placeholder colour
(8.11:1 on `--code-bg`). Recorded deviation from the compare head
pattern: no external font stylesheets on this page — type falls back
to the system stacks in `style.css`, so the tool page makes no
third-party requests and pasted text stays on the page.

- Job/copy: title "Secret scan for agent config — nothing uploaded";
  canonical `.../tools/secret-scan/`; meta description = the line
  below at **143 chars (≤160, untrimmed)**. Header copy verbatim:
  "Heuristic scan in your browser. Nothing is uploaded. A clean
  result is not proof no secret is present." + "Findings are shapes,
  not verdicts — confirm each one." No `<form>`; Scan / Clear /
  "Load a synthetic example" are `type="button"`.
- Detector (`detectSecrets(text)` in `src/secret-scan.ts`, pure and
  unit-tested): `AKIA[0-9A-Z]{16}` (aws-access-key);
  `ghp_[A-Za-z0-9]{20,}` / `github_pat_[A-Za-z0-9_]{20,}`
  (github-token); `sk-(proj-)?[A-Za-z0-9_-]{20,}` (openai-style-key);
  `-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`
  (private-key-block); `Authorization:\s*Bearer\s+\S{10,}`
  (bearer-token); `(postgres|mysql|mongodb|redis)://[^/\s:]+:[^@\s]+@`
  (connection-string; previews show scheme only, never user/password
  chars); generic credential assignment
  `(api[_-]?key|client[_-]?secret|auth[_-]?token|secret|token|password|passwd)\s*["']?\s*[:=]\s*["']?[^\s"']{8,}`
  (case-insensitive; optional quote covers JSON `"password": …`) is
  last. Overlaps dedupe by pattern priority —
  a specific shape wins over the generic assignment on the same
  span — then findings return in text order with 1-indexed line
  numbers. Every label is heuristic ("looks like …"; generic:
  "generic credential assignment (heuristic)").
- Masking: preview is first 4 + last 2 characters of the whole match
  (`…` alone at ≤6 chars); the full match is never rendered. Policy:
  at most the last 2 chars of any match are revealed (for generic
  assignments those are value-tail chars — recorded accepted risk,
  boundary-tested). Connection-string previews never include
  user/password chars. The UI
  builds result nodes with `textContent`/`createElement` only — no
  pasted text is ever inserted as HTML.
- Local-only: tool JS contains no upload calls (pinned by a
  source-scan test in `secret-scan.test.ts`); the synthetic sample
  (`SAMPLE_TEXT`, labelled synthetic on the page and in its first
  line) uses only fake doc-example values. Each finding carries the
  remediation line (rotate it, move it out of agent-readable files,
  broker presented downstream only) linking to
  `../../customers/#envelope`. Recorded exception: Vite's built
  chunk includes its inert modulepreload polyfill (fetches only
  same-origin static JS hrefs on old engines; pasted text never
  reaches it) — "nothing uploaded" refers to user content.
- Links/pins: the customers footer Product column gains exactly one
  `../tools/secret-scan/` "Secret scan" link. Deviation recorded:
  the touch list excluded `customers.test.ts`, so the footer pin
  lives in `secret-scan.test.ts` (same pattern as the compare
  pilot's footer pin location), alongside the Vite-entry pin.
- Verify (2027-01-02): `secret-scan.test.ts` 19/19 (per-pattern
  detector units, masking, dedupe, line numbers, empty input, UI
  scan/clear/sample/no-findings, source scan, chrome/footer/Vite
  pins); full playground suite + typecheck green; real-browser
  Sample+Scan exercised at desktop and 390 widths (7 findings,
  masked previews, no page h-scroll); `impeccable detect` 0
  anti-patterns.

## Glossary (/glossary/, 2027-01-02)

Fifth Vite MPA entry (`glossary/index.html`, input `glossary` in
`vite.config.ts` via `PLAYGROUND_GLOSSARY`, default the tracked source;
competitor-teardown adopt #4a). `pages.yml` untouched per touch list —
the local build emits `dist/glossary/index.html` directly
(deploy-workflow wiring is follow-up, same caveat class as the compare
pilot / free tool). Shared `main.ts`/`style.css` via the tech head
pattern; zero `main.ts`/`style.css` changes — the page composes only
existing classes (`.hero-copy`, `.sub`, `.sec-head`,
`.cust-cards-grid`/`.cust-card`, `.value-note`, `.site-footer`):
single-column hero, then a 12-card grid (3 columns → 1 column at
≤980px via `cust-cards-grid`), minimal footer.

- Meta: title "AgentID glossary — authority broker terms with bounds";
  description/og/twitter at **142 chars (≤160, untrimmed)** — length
  pinned in `glossary.test.ts` from the meta extracted from the HTML
  itself. Canonical/og:url `.../glossary/`, og:image the tech `og.png`
  (absolute). Intro line verbatim: "Words this site uses, with their
  bounds attached." Closing line verbatim (visible text): "Definitions
  follow docs/authority-broker/MANIFESTO.md and
  docs/reference/claims-register.md; bounds follow docs/LIMITATIONS.md."
- Terms (alphabetical, each an `h3` + definition ≤30 words — measured
  max 27 — + `Is not:` line): Ambient authority, At-most-once,
  Authority broker, Brokered credential, Cage, Envelope,
  Fail-closed default, Mandate (signed envelope), Offline verification,
  Receipt, Shadow mode, Tamper-evident. Each card carries its bound
  inline: routed paths only / routed-only; binding remains partial and
  status-list revocation is partial (expiry structural); signer-down
  may leave a receipt unsigned with a pending ML-DSA leg never plain
  valid; cage proof synthetic/local on Linux with ephemeral-runner
  proof owed at pilot; at-most-once, not exactly-once; tamper-evident,
  not tamper-proof; self-consistent checks vs UNVERIFIED without pinned
  keys; per-call by default with session reuse where configured;
  shadow trial forwarding annotated calls, not production-safe
  enforcement (S2-01 consequential calls still block in shadow).
  Definitions sourced to `docs/authority-broker/MANIFESTO.md`
  (six must-haves, anti-patterns, two-question test, what-it-is-not)
  and bounds to `docs/LIMITATIONS.md`; no new claim was added.
- Chrome/links: compare header (logo `../../`, Technical / Customers /
  GitHub); minimal footer with Glossary self-link (`../glossary/`) and
  Compare IAM. The technical footer Docs column gains exactly one
  `glossary/` Glossary link and the customers footer Product column
  exactly one `../glossary/` Glossary link (after Secret scan) —
  footer link only on each page, no other copy change. Footer pins
  live in `glossary.test.ts` (raw incidental imports of both files,
  same pattern as the compare pilot) because the touch list excluded
  `customers.test.ts` / the tech pins.
- Tests: `glossary.test.ts` (11 pins) covers title, extracted meta
  ≤160, canonical/og/twitter, intro + closing lines verbatim, header
  and footer chrome, no `<form>`/mailto, the Vite entry behind
  `PLAYGROUND_GLOSSARY`, term count == 12 with alphabetical heading
  equality, each extracted definition ≤30 words, one `Is not:` per
  term, the bounds phrases above, and the absolute-protection token
  only inside its negation (checked on normalised text).
- Verify (2027-01-02): `glossary.test.ts` 11/11 in a full suite of
  106/106; typecheck clean; sync to temp outs exit 0 with tracked
  sources byte-unchanged; claims gate PASS R1–R9 (also with the new
  files staged so the gate scans them); ux guards and customers CTA
  script PASS; build emits `dist/glossary/index.html` and serves 200
  at `/glossary/`; screenshots read at 1440 and 390 widths (plus a
  tall 1440 capture covering closing line + footer); `impeccable
  detect` file exit 0, URL detect 0 anti-patterns with 2 straggler
  advisories (single-word last lines in the Cage and Shadow mode
  cards at desktop width — advisory only, left as recorded P3).

## Breach-analysis cadence (adopt #4b, 2027-01-02)
Recurring incident→boundary cards feed /customers/#why-now. Template = S5
spec in intent-work/agentid-customers/BUILD-SPEC.md (S5 section): dated
headline, what happened (2 lines), denominator or n=1 label, boundary
absent with firewall wording (mapping never prevention), unknowns,
source line with full-read date. Rules: primary read in full or card
drops (never softened); numbers carry denominator+date-kind+source in
the same visual field; no trend/efficacy borrowing from market records.
Trigger: new primary incident record (postmortem/notice/study) relevant
to custody, envelope, fence, or receipts. Owner: founder review before
publish; verification log per card in intent-work/agentid-customers/.

## Hero trust layer — main page (2027-01-02)

Copy amendments only (two-page review + AgntID anatomy presentation
patterns; no capability changes, no commit/push by this task):

- **Category:** hero-category line and `og:image:alt` both now read
  verbatim "AgentID is an agent execution authorization and control
  layer: a signed mandate decides each routed call outside the agent —
  and leaves a receipt." The superseded "runtime intent-based
  authorization layer" phrase is asserted absent from the main page.
- **Proposition cards:** `.hero-props`/`.hero-prop` static 2×2 grid
  (1px-gap token grid like `.mech-grid`) under `.sub`, before
  `.hero-install`: Enforce authority / Broker credentials /
  Produce evidence / Restrict execution — strings pinned verbatim.
- **Trust modes:** `.trust-modes` LEFT "Self-consistency — limited
  trust: checks chain + signatures against keys carried in the
  bundle." / RIGHT "Pinned-key verification — stronger trust: checks
  against keys you supply independently (--keys); self-crafted bundle
  keys rejected." with `.trust-default` under: "Default (no keys
  pinned) prints UNVERIFIED — expected, not INVALID." Sits in the
  Verify beat below the QS_VERIFY capture; capture untouched.
  Wording stays within shipped modes (`self_consistency_only` /
  `pinned_keys` / `unverified_keys_not_pinned`; PQ-pending exit 3 is
  never plain valid).
- **Cage H2:** "On Linux, restrict the agent's execution paths — not
  just its tool calls." Residuals beneath unchanged; old H2 asserted
  absent (cage-scoped pin).
- **Meta:** hero sub unchanged at **159 chars**, so description /
  og:description / twitter:description carry it verbatim — no trimmed
  variant, no deviation. Extracted length ≤160 asserted per tag.
- **Fold (hero/trust CSS only):** `.hero-split` padding-top
  8rem→7rem, `.hero-props` margin-top 1rem, card vertical padding
  .75rem→.6rem, `.hero-install` margin-top 1.4rem→1rem. Measured at
  1440×900 (Playwright rects): h1 112–371.6, sub 395.6–495.7, cards
  511.7–673.4, install 699.0–880.0 — all ≤900 (pre-tweak install
  bottom was 912.1, failing the fold).
- **Bounds unchanged:** mandate authoring = action+system grants +
  amount caps; no file/resource-value denial is shipped (`git_add
  .env` allowed remains current truth — resource-level restriction
  still absent, see LIMITATIONS). Sync ran against temp OUTs:
  QS_VERIFY bodies identical across both OUTs, tracked sources
  byte-unchanged; churn ids only (new pane receipt
  `rcp_c864f868…889`, capture date 2027-01-02). Verify: playground
  suite 106/106, typecheck/build exit 0, preview 200 at `/`, ux
  guards + CTA exit 0, impeccable detect file+URL exit 0 (advisories
  only: kept numbered labels, em-dash density). Claims gate exit 1 on
  a pre-existing R4 hit in the tracked two-page review file itself
  (HEAD `2dd2acd`, untouched by this diff; zero hits in the five
  touched files).

## Route rename — /customers/ → /proof/ (2027-01-02)

Review P1: the Customers title set a customer-story expectation; no
customers exist. Route only — page content unchanged except
route/canonical/title-labels:

- **Move:** `playground/customers/index.html` → `playground/proof/index.html`
  (git mv). Old path stub at `playground/public/customers/index.html`
  (verbatim-copy zone like `versions/`): canonical + meta refresh
  `0;url=/agentid-core/proof/` + script
  `location.replace('../proof/'+location.hash+location.search)` +
  visible link "This page moved to Proof & design partners";
  title "Moved — AgentID Proof".
- **Title:** page `<title>` and `og:title` (twitter mirrors) now
  "AgentID proof — recorded runs, receipts, limits" (was
  "agentid — give the task, not the credentials"). Canonical/og:url/
  twitter:url → `https://rajat397.github.io/agentid-core/proof/`.
- **Labels:** tech header "For teams" → "Proof", footer → "Proof page";
  other pages nav "Customers" → "Proof", footer "Customer page" →
  "Proof page". Proof-page self nav unchanged (in-page anchors).
- **Build:** vite input `proof` behind `PLAYGROUND_PROOF` (was
  `PLAYGROUND_CUSTOMERS`); sync script `PROOF_SOURCE`/`PROOF_OUT`
  behind `PLAYGROUND_PROOF_OUT` (renamed consistently); pages.yml
  sync/build env + `mv dist/proof/...`; CTA gate steps target proof
  source + `dist/proof` (`scripts/check-customers-cta.sh` filename
  kept, default target now `playground/proof/index.html`).
- **Tests:** `customers.test.ts` → `proof.test.ts` (git mv);
  imports `../proof/index.html?raw`; compare/glossary/secret-scan
  pins updated (`../../proof/#proof`, `../../proof/#envelope`).
  No For-teams pin exists in `ux-regressions.test.ts` (grep-verified);
  the pin lives in `proof.test.ts`.

## AgntID presentation system (main + proof only, 2027-01-02)

Founder-directed presentation rebuild: main (`index.html`) and proof
(`proof/index.html`) now render in the exact presentation system of
the founder's reference site AgntID (agntid.ai) — color, type, hero
pattern, and story shape copied; all content, claims, captures, and
anchors remain AgentID-audited; authorized copy-surface changes only:
CTA labels (Install with Homebrew / Verify a receipt → #try/#proof),
theme-color, mint H1 spans, meta descriptions (see LIMITATIONS). No AgntID name/logo art
is used (new inline SVG shield-check mark + "AgentID" wordmark).
Compare/glossary/tools pages are untouched and keep the canonical
squared world above.

- **Scope mechanism:** `body[data-theme="agnt"]` (main also
  `body.agn-main`, proof `body.agn-proof`) with an appended token-remap
  layer at the end of `src/style.css`. The layer redefines the existing
  token vars (`--bg`, `--panel`, `--accent`, `--amber`, …) under that
  scope, so every existing component class restyles without markup
  churn; the old `:root` stays (guard script + other pages). Agnt-only
  classes: `.agn-h1-accent`, `.agn-attr`, `.agn-ctas`,
  `.agn-formula`/`.agn-formula-token`, `.agn-logo-mark`.
- **Tokens extracted** (reference live CSS `.dark` block, hsl channels
  verbatim; hex computed): background `216 17% 5.5%` (#0C0E10), card
  `220 14% 8%` (#121317), foreground `210 7% 96%` (#F4F5F6),
  muted-foreground `214 8% 59%` (#8E959F), border `213 15% 15%`
  (#21262C), accent `158 60% 56%` (#4BD2A1), accent-foreground
  `220 25% 8%` (#0F131A), secondary `216 14% 13%` (#1D2026),
  radius `.75rem`. Derived steps (recorded): `--line-2` 21% lightness,
  `--dim-2` 53%, `--red` text tint `0 72% 62%` (ref destructive 55%
  measures 4.25:1 on card — below the small-text floor; tint 5.16:1).
  Measured: muted-fg on bg 6.40:1, on card 6.14:1; accent on bg
  10.16:1. SVG diagrams recolored to the same hexes (amber `#E6B667`
  → accent `#4BD2A1`, fills → `#1D2026`, strokes → `#59636E`; denied
  red kept for small-text contrast).
- **Fonts provenance:** self-hosted variable woff2 files taken from
  the founder's AgntID site files, kept in `playground/public/fonts/`
  with original filenames: Space Grotesk (wght 300–700,
  `0c89a48fa5027cee-s.p.4564287c.woff2`, display), Inter (100–900,
  `83afe278b6a6bb3c-s.p.db206357.woff2`, body), JetBrains Mono
  (100–800, `70bc3e132a0a741e-s.p.15008bfb.woff2`, mono). Per-page
  `@font-face` in each head (main `fonts/…`, proof `../fonts/…`,
  `font-display: swap`); Google Fonts links removed from these two
  pages only. Detector note: `impeccable detect` exits 2 on both
  pages solely on `[overused-font]` (Inter/Space Grotesk) — a recorded
  override: the fonts are the brief-mandated reference faces.
- **Main hero (reference pattern):** centered, dot-grid
  (radial-gradient dots), `padding-top` 8rem (10rem ≥768px), H1 Space
  Grotesk 700 clamp(2.6rem, 5.4vw, 4.375rem) tracking −.025em with
  "scoped authority," in accent, sub ~20px, mono attribute line
  (`.14em`, accent): EXECUTION-TIME · LEAST-PRIVILEGE · ROUTED MCP ·
  OFFLINE-VERIFIABLE, pill CTAs (mint "Install with Homebrew" → `#try`,
  ghost "Verify a receipt" → `#proof`), formula pills (Signed mandate
  + Routed action → Allow / Deny + receipt, last pill accent), install
  capture below, receipt pane, then the 4 principle cards as a
  full-width row (Enforce authority / Broker credentials / Produce
  evidence / Restrict execution), category line last. Section headings
  Space Grotesk 30–36px left-aligned, section pad 7rem, cards radius
  `.75rem` with full borders (no one-sided bars).
- **Proof hero:** same tokens/type/header; H1 mint span on
  "AgentID denies"; split film layout, chips, formula strip (last
  token accent), and CTAs retained per brief. Envelope fields render
  as hairline-divided cells of one card (no nested cards).
- **Tests:** ux-regressions + proof pins updated only where the hero
  moved (normalised-H1 extraction + mint-span pins, theme-color
  `#0C0E10`, CTA labels, props-after-install order, fragment ordering
  in proof) and extended (font-face filenames per depth,
  `data-theme="agnt"`, agn hero classes, attribute/formula strings).
  All capture, claim, QS-equality, and other-page pins unchanged.
