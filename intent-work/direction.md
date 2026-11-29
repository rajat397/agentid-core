# Direction — resolved

Operator chose **Protocol lanes** after the three-way comparison, and asked for a product-first page with an investor lens. The canonical world is now the graphite drawing-board system in `playground/src/style.css`; the copper-board, trace-waterfall and earlier audit-ledger/pouch worlds were deleted with the review harness. The deal's raised lines were kept: one unvarying line weight, a persistent red denial state, and stacked ruled sections. Rejected: PCB familiarity, monitoring-dashboard reading, and the "paper ledger is not valuable to an investor" assessment.

The original comparison below is retained as the decision trail.

# Direction — two worlds, decision pending (historical)

Operator asked to see directions 1 and 2 side by side before choosing. Primary axis: **material world** — what the page is physically made of, not its accent colour. Both answers carry the same product truth, the same capture markers, the same anchors and links, and three equal audience routes in the first viewport.

## 1. Audit ledger (dealt)
- World: cold ruled ledger stock, black accounting ink, tabular figures, double rules, one vermilion denial stamp.
- First viewport: headline as a ledger entry; signed decision ledger as a ruled account with debit (authority issued), credit (authority spent) and a running balance; three audience tabs filed level at the top; primary action visible as a runnable entry.
- Signature interaction: stepping the journey registers another entry; the denial stamps in red; the chain remains in the margin.
- Risk: paper can read soft. Mitigated by hard rules, cold grey-green stock, tabular numerals and no illustration.

## 2. Chain-of-custody pouch (pick)
- World: manila evidence envelope, cotton tape, numbered seal, witness lines and docket labels.
- First viewport: headline over an open pouch; the decision ledger is the item inside, sealed and docketed; three equal tabs protrude from the pouch; primary action is an evidence-request slip.
- Signature interaction: stepping the journey moves the item through custody states; the seal stays unbroken through verification.
- Risk: closest to the familiar compliance-template look; mitigated by material coverage and real docket detail, not a badge slapped on the default page.

## Rejected in this round
- Collider event display: strong technical identification, but concentric tracks cannot carry a linear authority chain (product-clarity failure).
- Luxury flagship, flash-scrawl sleeve, paper automata, cloud quarry, one-bit desktop: declined on audience identification and product clarity; one-bit desktop also uses a tool as costume. Disciplines kept: monumental type, a persistent red state mark, sectional stacking.

## Acceptance criteria (both variants)
1. `?__variant=ledger` and `?__variant=pouch` render full-size in the real page with real generated captures; picker is outside the design system, keyboard operable, URL is source of truth.
2. First viewport: headline + signed decision ledger proof + three equal audience routes + visible primary action at 1440 and 390.
3. All claim strings, capture markers, section IDs and URLs unchanged; `ux-regressions.test.ts` and `check-ux-regressions.sh` still pass.
4. `npm run typecheck`, `npm test`, `npm run build` all pass.
5. Screenshots at 1440/768/390 for both: no blank/clipped regions, body contrast ≥4.5:1, focus visible, reduced motion honoured.
6. On choice: promote one into `style.css`/`index.html`, delete the harness and the losing world, re-run all gates, then adversarial review.
