# Direction + acceptance criteria (2026-01-02)

## Direction
Scoped presentation system: `body[data-theme="agnt"]` (main also `body.agn-main`) token remap in appended style.css layer + per-page local `@font-face`. Existing classes keep working on all other pages; agn overrides win by later cascade + specificity on the two reskinned pages only.

Main hero → reference pattern: centered, dot-grid, H1 Space Grotesk with mint "scoped authority,", sub, mono attribute line, mint pill CTA (#try) + ghost (#proof), formula pills, install capture below, receipt pane, 4 principle cards row, category line. All existing copy/captures/markers preserved.

Proof hero: same tokens/type/radius/header; H1 mint "AgentID denies"; split film layout, chips, formula strip, CTAs retained.

## Acceptance criteria
1. Both pages load local fonts (no Google Fonts request on main/proof); font-face pins present.
2. Main H1 normalised text still equals the pinned H1; mint span wraps exactly "scoped authority,". Proof H1 normalised equals pinned H1; mint span wraps "AgentID denies".
3. Attribute line, formula pills, CTA labels/hrefs present on main; principle cards row present with pinned strings.
4. All capture markers + claim strings unchanged (sync both OUTs exit 0, QS bodies identical); all non-hero pins pass unmodified.
5. npm test all green; typecheck exit 0; claims PASS; ux guards PASS; CTA script PASS.
6. impeccable detect file+URL on both pages: 0 failures (advisories recorded).
7. Screenshots 1440/768/390 main + proof hero read clean; side-by-side vs /tmp/opencode/agntid-ref/home-1440.png reported honestly.
8. DESIGN.md gains "AgntID presentation system" subsection; LIMITATIONS gains presentation-rebuild bullet. No commit/push.
