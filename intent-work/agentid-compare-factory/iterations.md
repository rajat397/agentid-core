# Iterations — compare factory

- Intake: spec+pilot+vite+tests+DESIGN+LIMITATIONS+claims/sync/ux/CTA scripts read. Limiting factor: verbatim fidelity.
- RED: compare.test.ts factory imports missing -> suite fail (resolve import policy page) confirmed.
- GREEN: generated 3 pages from pilot template + vite env inputs + pilot footer siblings; compare.test 38 passed.
- Docs: DESIGN factory subsection + LIMITATIONS factory bullet.
- Verify: sync OUTs exit0 hashes identical (index a2ebb057…, customers 96b09cbd…); npm test all 73 passed; typecheck exit0 (npm --prefix playground; bare root run false-fails Missing script); claims staged PASS R1-R9 ALL CLAIMS GATES PASSED then unstaged; ux guards PASS; CTA PASS customers + ×4 compare; build exit0 dist 4 compare entries; serve 200 /, ×4 compare, /customers/; screenshots 1440/390 ×3 read clean; impeccable file+URL each exit0 (silent). Registry R13 added + validate PASS 13 entries.
- Adversarial: dispatch attempted, failed "Subagent depth limit reached (1)" (nested dispatch unavailable in this session) — parent must fire adversarial-reviewer; NOT claimed done. Independent third check instead: python extraction of every SPECS.md quoted string ≥25 chars per section vs normalised HTML — all present except the 3 meta strings (head-only; meta verified by extracted-length tests 151/142/147).
- NO commit/push (staged only transiently for claims, restored unstaged; HEAD unchanged 9a095b0).
