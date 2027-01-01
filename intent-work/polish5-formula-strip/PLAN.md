# Polish pass #5 — hero formula strip (/customers)

Intent: compress the category formula to one visual line (competitor teardown
adopt #2, intent-work/competitor-agntid/ANALYSIS.md:13): "Signed mandate +
Routed action → Allow / Deny + receipt". Job of /customers hero: convert to
first verified denial; hero must not lose film/proof from the first viewport.

Limiting factor: fold at 1440x900 — strip height (~one mono line) added to the
left column must not push the film or the category line out of view. Placement
(above chips vs under chips) is decided by BEFORE measurements of hero-copy vs
hero-right heights and .hero-category top.

Acceptance:
1. Strip exact normalized text "Signed mandate + Routed action → Allow / Deny + receipt" present once in S1; four mono tokens; "Routed action" not bare "action".
2. Order H1 < sub < strip < chips (or strip under chips if fold forces it — tradeoff noted); H1/sub/chips/film/category byte-identical.
3. cust-* class, mono, token colors only, static (no new motion), contrast ≥4.5:1 for text tokens; wraps at 390, no page h-scroll.
4. Film top + category line still in first viewport at 1440x900 (measured, screenshot read at 1440/768/390).
5. Tests pin strip; npm test, typecheck, claims, ux guards, CTA script green; impeccable detect delta quoted.
6. playground/DESIGN.md ledger line + docs/LIMITATIONS.md bullet (one line). No commit/push.

Iterations log: (appended below as run progresses)
- INTAKE/AUDIT: PRODUCT.md, playground/DESIGN.md, customers/index.html, style.css cust-* block, customers.test.ts, competitor ANALYSIS read. Job sentence: /customers converts a skeptical visitor to a first verified denial/receipt check.
- BEFORE probe (playwright, dev server): @1440x900 film top y128, category y1173 (already below fold), hero-copy 608.8px vs hero-right 612.2px. Impeccable before: 0 failures, 7 advisories.
- TDD RED: new pin failed (formula count 0, 17/18 customers tests pass).
- APPLY: +1 HTML line (cust-formula-strip, 4 cust-formula-token spans) between sub and chips; +2 CSS rules (flex wrap, gap .35rem, margin-top .9rem, .78rem mono, padding .3rem/.55rem, var colors only, static).
- MEASURE: strip one 30.3px line @1440 (y526), hero-copy +44.7px, film top y149 (grid centering +20.6px), category y1214 (+41.2px, was already below fold — placement-neutral vs under-chips, same column/height). @390 wraps 2 lines (66.2px). sw==iw all widths. Screenshots before/after 1440/768/390 read.
- GATES: npm test 35/35, typecheck clean, check-claims ALL PASSED, check-ux PASS, check-customers-cta PASS, check-limitations PASSED, vite build ok, impeccable after 0 failures / 7 advisories (delta 0). DESIGN ledger + LIMITATIONS bullet added. No commit/push.
