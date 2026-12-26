# P21 conformance claim

Claim: `agentid-conformance/P21/v1-core` for the scope listed below.
Spec: `docs/ideal-state/specs/P21-claim-discipline.md` (revision
2026-12-26 P21-A).
Vectors: `testdata/p20-receipt-vectors.json` (receipt vectors reused as
the claim-evidence base) +
scripts: `scripts/check-claims.sh`, `scripts/check-limitations.sh`.
Results: `bash scripts/check-claims.sh` (ALL CLAIMS GATES PASSED —
vocabulary compliance only, not honesty proof, P21-R06) and
`go test ./internal/agentid -run 'TestP21|TestClaims|TestP12NoExactlyOnce'`.

| Req | Status | Evidence |
|---|---|---|
| R01 today/target split + check per claim | partial | Claim records table in `claims-register.md` (label + check per public claim); enumeration is curated, not mechanically derived from all docs |
| R02 no false certification/customer/endorsement | partial | R1/R2/R5 gate rules + boundary-anchored patterns; implied-endorsement pattern added to R5; logo-image review remains manual |
| R03 honesty phrases pinned by tests | partial | ux-regressions pins + limitations phrases + P12 wording scan; README/PRODUCT copy pins are partial |
| R04 LIMITATIONS every task + gate green | shipped | `require-limitations-update.sh` in pre-commit/commit-check and `bash scripts/check-claims.sh` wired into `scripts/commit-check.sh`; gate green at claim time |
| R05 banned vocabulary never ships | shipped | R1–R7 rules with homoglyph normalization (Unicode hyphens folded, zero-width stripped; falsified in `TestP21HomoglyphGate`) |
| R06 PASS cited with vocabulary caveat | partial | Gate prints the caveat on PASS; LIMITATIONS carries it; older evidence docs quoting bare PASS are historical records |
| R07 numbers carry method+denominator | partial | Benchmark line carries machine/n/date/warm-ups/method and is pinned in ux tests; no mechanical bare-number gate |
| R08 claims register exists, indexed | partial | Register (+ claim records) linked from LIMITATIONS; per-claim owner/lifecycle state machine not implemented |

This claim is only as strong as the gate run named above: re-run
`bash scripts/check-claims.sh` before citing it.
