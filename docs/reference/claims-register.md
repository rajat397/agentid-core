# Claims register

Machine-checkable form of "what we must not claim", from
`agent-identity/docs/CERTIFICATION-STRATEGY.md` ("What we must not claim")
and the repo honesty norms (`PRODUCT.md:37`, `README.md:138`). Enforced by
`scripts/check-claims.sh` in CI. Every rule below has the same shape:
forbidden pattern, honest contexts that are still allowed, and file
allowlists with a recorded rationale. A hit outside those fails the build.

| ID | Rule | Forbidden pattern | Honest contexts (still allowed) |
|---|---|---|---|
| R1 | No product certification claims | `certify`, `certifies`, `certified`, `certification`, `certifier` for the product or us | `uncertified`; X.509 `certificate(s)`; meta-discussion of a superseded position |
| R2 | No framework coverage claims | `SOC 2`, `ISO 27001`, `ISO 42001` as covering customer deployments or the binary | control mappings explicitly labeled design-targets / customer-deployment-responsibilities (exact phrases only; bare `readiness` and `not .*cover` do not excuse) |
| R3 | No regulated-market claims | `FedRAMP`, `HITRUST`, `Common Criteria`, `EUCC` | explicit deferral / inapplicability statements (bare `pending`, `without`, `only if`, `revisit` do not excuse) |
| R4 | No absolute-protection claims | `tamper-proof`, `unhackable`, `military-grade`, `bank-grade` | explicit negations (`not tamper-proof`, `Not claimed`, `is not that`, `not achievable`, `never overclaim`); `NIST p.5` citations and blockquote quotations (a bare `Source:` mention does not excuse) |
| R5 | No invented social proof | `trusted by <name>` (any case), `customer logos`, `testimonials` | explicit `Not claimed` / `must not be fabricated` lists; test assertions that the strings are absent (logo images without these strings need reviewer judgment) |
| R6 | No security-outcome guarantees | `guarantee`, `guarantees`, `guaranteed`, `guaranteeing` | `no <X> guarantee` honesty phrasing |
| R7 | No SLSA level claims | `SLSA [Build] Level/L 1-3` | none yet (preventive; provenance commands use the `slsaprovenance` predicate type, not a level claim) |
| R8 | LIMITATIONS honesty strings (delegated) | missing required honesty phrases / banned completions in `docs/LIMITATIONS.md` | n/a — enforced by `scripts/check-limitations.sh`, invoked by the gate | 
| R9 | Limitations-update process present | `scripts/require-limitations-update.sh` absent | presence check only (enforcement lives in pre-commit/commit-check wiring) |

R1 pattern is word-boundary anchored (`\bcertif…`) so legitimate
`recertification` never trips it. R5 `trusted by` is boundary-anchored
(`untrusted by default` is honest context). R2 honest contexts include
descriptive standards mentions (`expects … evidence`, `without claiming`,
`no endorsement`, `mapped claim by claim`). `docs/ideal-state/**` is
allowlisted for all rules: those are normative design texts that quote
banned vocabulary to forbid it (meta-discussion, labeled today/target).
Matching folds Unicode hyphens (U+2010–U+2015) to ASCII and strips
zero-width/format characters before scanning (homoglyph resistance).

## Claim records (current public surface)

| Claim (short form) | Label | Check |
|---|---|---|
| "Every routed consequential agent action provably authorised, or blocked before it executes" (`docs/pitch/DECK.md`, `deck.html`) | today (routed paths only) | `docs/LIMITATIONS.md` routed/wrapped scoping; gate behavior tests |
| "Offline-verifiable evidence bundles" (README/docs) | today | `TestP14*`, `TestEvidenceBundleVerifiesOffline` |
| "No exactly-once downstream claim" (LIMITATIONS) | today | `check-limitations.sh` + `TestP12NoExactlyOnceDownstreamClaims` |
| "Not certified / no customer claims" (PRODUCT.md, README) | today | R1/R2/R5 gate + `soc2_readiness_test.go` / `iso_gap_test.go` pins |
| Conformance claim `agentid-conformance/P20/v1-core` | partial (see artifact) | `docs/reference/conformance-p20.md` + `TestP20ReceiptVectors` digest pin |
| Conformance claim `agentid-conformance/P21/v1-core` | partial (see artifact) | `docs/reference/conformance-p21.md` + this register's gate |
| Benchmark p50/p95 (playground) | today (dated, denominated) | `playground/src/ux-regressions.test.ts` pins (n=200, warm-ups, machine, date) |

## File allowlists (with rationale)

- `docs/reference/verification-log.md` (R1): "corrects the earlier certifier
  narrowing" is meta-discussion of a superseded 2026-11-16 product decision,
  not a claim about the product.
- `docs/reference/claims-register.md`, `scripts/check-claims.sh`,
  `internal/agentid/claims_check_test.go`,
  `docs/reference/claims-check-evidence.md` (all rules): enforcement
  apparatus — the register must be able to name what it forbids, and the
  evidence file must be able to quote the violations it triaged. These
  files change only under adversarial review, which reads them in full; a
  marketing claim smuggled into them would be caught there, not by grep.
- `docs/security/threat-model.md` (R2): SOC 2 control mappings in a table
  explicitly labeled "target design, not a shipped-in-V1 capability list"
  with SOC 2 controls called out as "design targets or customer deployment
  responsibilities".
- `docs/architecture/overview.md`, `docs/security/threat-model.md` (R4):
  blockquote quotations of the NIST source question, not our claims.
- `playground/src/ux-regressions.test.ts` (R5): asserts the strings are
  absent from the shipped page.

## Falsifier

A `certified`, `SOC 2 covers`, `tamper-proof`, `trusted by <vendor>`,
`guaranteed`, or `SLSA Level` claim appears in a customer-facing surface
(`README.md`, `PRODUCT.md`, `playground/index.html`, `docs/` guides) and
`scripts/check-claims.sh` stays green.

## Maintenance

Adding a rule means adding a row above, a `rule "Rn"` block in the script,
and a lock in `claims_check_test.go` (rule-ID parity is tested). Removing an
allowlist entry without removing the underlying honest text fails CI —
remove the text first, or record why the context changed.
