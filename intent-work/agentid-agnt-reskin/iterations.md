# Iterations (2026-01-02)

- Intake: repo inspected (index/proof/style/tests/sync/guards), reference tokens verified in live CSS, font variable axes verified, contrast computed. Baseline git state: playground tracked sources clean at d8dfe4d; fonts untracked.
- RED: pins added first (normalised-H1 spans, theme-color, CTA labels, props order, font-face/theme/class pins) — 6 failed / 103 passed, exactly the authorized pins.
- GREEN: appended `body[data-theme="agnt"]` token-remap CSS layer; main hero restructured (centered dot-grid, attr line, pill CTAs, formula pills, principle row under hero); proof mint span + same tokens; SVG recolor to token hexes. One self-inflicted pin bug (logo pin scoped to hero slice) fixed in the test.
- Detector iteration: URL detect flagged line-length on cage-note (widened hero-right) → capped at 54ch; nested-cards on proof envelope fields → hairline-divided cells (1px gap). Re-detect: sole remaining warnings = overused-font (Inter/Space Grotesk, brief-mandated reference faces — recorded override in DESIGN.md).
- Verify (final): tests 109/109, typecheck 0, sync both OUTs exit 0 (QS identical, tracked sources' captures untouched), claims ALL PASS, ux guards PASS, CTA PASS (source + dist/proof), build exit 0, serve 200s (pages+font), screenshots 1440/768/390 + tall/full + reduced-motion read clean, envelope crop re-shot after gap fix (hairlines clean).
- Recorded: DESIGN.md "AgntID presentation system" subsection + LIMITATIONS bullet. No commit/push. Fonts remain untracked for parent publish.
