# Direction — compare factory pages 2–4

Chosen: clone pilot DOM per page, substitute spec title/meta/canonical/H1/sub/where-it-fits/matrix cells/does-not-prove bullets/FAQ Q1-Q2 (Q3/Q4 verbatim from A for B/C), omit Other-options (no copy in spec), keep residuals-strip/FAQ/CTA/footer structures, add sibling links (other 3) in footer Product column before License, labels: "AgentID vs IAM", "AgentID vs policy engines", "AgentID vs DIY hooks", "AgentID vs vaults" with href ../<slug>/.

Rejected: inventing Other-options cards (would violate verbatim/no-invented-claims); adding self-link in footer (brief: links to other 3); new CSS/main.ts (pilot composes existing classes only).

Acceptance:
- 3 pages exist, pilot DOM/classes mirrored, spec copy verbatim (normalised)
- meta extracted from HTML length ≤160 per page; title/H1/sub/canonical/og pinned
- matrix headers + row labels + cells verbatim; discusses exactly once/page; verify href; no form/mailto; FAQ Q1 strings
- vite 3 env-overridable inputs documented; pilot pins intact
- sibling links: each compare footer links other 3 slugs exactly once
- DESIGN factory subsection + LIMITATIONS bullet (factory 2-4 shipped; cells category-scoped generic, no vendor assertions)
- verify: sync OUTs unaffected, npm test all, typecheck, claims, ux guards, CTA script, build dist 4 compare entries, serve 200x4+/ , screenshots 1440/390 each read, impeccable detect each quoted
- NO commit/push
