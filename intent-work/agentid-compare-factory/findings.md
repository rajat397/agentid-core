# Findings — compare factory

- Pilot `/home/rajat/agentid-core/playground/compare/agentid-vs-iam/index.html` (157 lines): head pattern title/meta≤160/canonical/og/twitter/og.png/theme #121A1F; header logo ../../, nav Technical/Customers, mobile-nav details, GitHub ↗; hero single-col .hero-copy + cust-formula-strip 4 tokens; where/martix/does-not-prove/faq/next/footer; script /src/main.ts; stylesheet /src/style.css?v=9.
- Spec template line 3 freezes same + does-not-prove heading, FAQ x4, CTA Verify->../../customers/#proof + Discussions once + public note, no form/mailto, cells ≤18w (checked at build by eye/scripts).
- Meta lengths verified by python: A 151, B 142, C 147 (all ≤160). H1s 8 words each (≤9w).
- Vite pilot: PLAYGROUND_COMPARE env, input key `compare`, default compare/agentid-vs-iam/index.html. Extension: PLAYGROUND_COMPARE_POLICY/_DIY/_VAULTS with keys comparePolicy/compareDiy/compareVaults, documented in code comment.
- Claims: scripts/check-claims.sh scans `git ls-files` only; new pages must be staged (not committed) for an honest R1 run, then unstaged. Spec copy contains no certif token on inspection; vaults "rotation" is not an R1 token.
- Sync: scripts/sync-playground-captures.sh supports PLAYGROUND_INDEX_OUT + PLAYGROUND_CUSTOMERS_OUT to temp copies; tracked index/customers must hash-identical before/after.
