<!-- Normative spec P21. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P21. Claims never exceed proof

**Rev 2026-12-26 (P21-A):** shipped: claims gate green repo-wide (anchored patterns kill recertification/trusted-by false positives; ideal-state meta-discussion allowlisted; homoglyph folding + zero-width stripping with temp-repo falsifier; PASS output carries the vocabulary-not-proof caveat); doctor hard-fail listing complements the gate; claim records table + conformance artifact (`conformance-p21.md`) with per-requirement statuses; R8/R9 documented as delegated/process rules with parity-test recognition. Remaining: per-claim inventory is curated (not mechanically enumerated), implied-endorsement/logo review stays human, bare-number gate is review-only.

**Rev 2026-12-22 (round 3):** R02 and R04 are relabeled `partial`: the claims gate is green for `docs/ideal-state/` but reports FAIL on pre-existing content outside it, so the green claim is now scoped in both rows (pass-3 P2-7).

**Impact:** supporting. **Invariants touched:** I7.

## P21.1 Scope and conformance target

This point governs public and internal claims, their labels, their checks, and the gates that pin honesty phrases. It does not govern whether a mechanism works (the other points do).

Conformers: everyone who writes a claim: docs, site copy, release notes, issue comments, pitch material.

## P21.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P21-R01 | MUST | Every public claim MUST carry a today/target split and a check (test, gate, or cited artifact). | I7 | T-P21-R01 | §F P21 §4 |
| P21-R02 | MUST | No certification, customer or endorsement claim may be made that is not true; none may be implied. | I7 | T-P21-R02 | §F P21 §2 |
| P21-R03 | MUST | Honesty phrases MUST be pinned by executable tests so copy edits cannot drift them. | I7 | T-P21-R03 | §F P21 §4 |
| P21-R04 | MUST | `docs/LIMITATIONS.md` MUST be updated every task and the claims gate MUST stay green. | I7 | T-P21-R04 | §F P21 §4 |
| P21-R05 | MUST | Banned vocabulary (certification claims, unqualified "SOC 2 compliant", "tamper-proof") MUST never ship. | I7 | T-P21-R05 | §F P21 §4 |
| P21-R06 | MUST | Wherever a gate PASS is cited, it MUST be stated that this is vocabulary compliance, not honesty proof. | I7 | T-P21-R06 | §F P21 §4 |
| P21-R07 | MUST | A benchmark or performance number MUST carry its method and denominator (machine, n, date, warm-ups, measurement type) or MUST NOT be cited. | I7 | T-P21-R07 | §F P21 §7 |
| P21-R08 | SHOULD | A claims register SHOULD exist for the current public surface, linked from one indexed home. | I7 | T-P21-R08 | §F P21 §3 |

## P21.3 Data model

`docs/reference/claims-register.md`; `scripts/check-claims.sh` (vocabulary gate); `scripts/check-limitations.sh`; `scripts/require-limitations-update.sh`; `.githooks/pre-commit`; pinned honesty tests (e.g. `playground/.../ux-regressions.test.ts`). Claim record: `{claim text, today/target label, check (test id | gate | artifact path), owner}`.

## P21.4 State machines

Claim: `draft → labeled → checked → published`; `published → stale` when the underlying evidence changes (new LIMITATIONS entry) and must be re-labeled before re-publication. A claim with no check is `unverifiable` and MUST NOT be published.

## P21.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `CL-E001` | claim drift in new copy | pinned test fails; gate fails |
| `CL-E002` | banned vocabulary | gate fails |
| `CL-E003` | unlabeled target claim | review fails |
| `CL-E004` | number without method | docs review fails |
| `CL-E005` | LIMITATIONS stale | `require-limitations-update` fails |

No error maps to allow (in this case: to publish).

## P21.6 Security considerations

Threats are reputational and legal rather than cryptographic: overstated compliance, implied customer endorsement, unverified benchmark numbers, leaked customer details in claims. Answers: labeled targets, sourced numbers with denominators, no customer names without permission, gates that pin wording. A gate pass can never prove semantic honesty - human and adversarial review remain.

## P21.7 Privacy considerations

Claims MUST NOT leak customer details, deployment identifiers, or personal data. Benchmark artifacts cited by claims must be redacted consistently with P15.

## P21.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Every claim in the register has a label and check. | A claim without a today/target label fails review. | A "shipped" label contradicted by LIMITATIONS fails. |
| R02 | No certification claims; honest wording passes. | A fixture claiming "SOC 2 certified" fails the gate. | An implied endorsement ("used by industry leaders") with no customer fails review. |
| R03 | Pinned phrase tests pass on current copy. | Changing a pinned phrase without changing the test fails. | A reworded sentence that weakens a qualifier (drops "routed paths only") fails. |
| R04 | LIMITATIONS updated for the change. | Missing update fails pre-commit. | An update that drops a required honesty bullet fails `check-limitations`. |
| R05 | Clean docs pass. | "tamper-proof" fails the gate. | Homoglyph or hyphenation trick ("tamper‑proof" with a non-ASCII hyphen) is caught or fails review. |
| R06 | Gate citation includes the caveat. | Citing "gate green" as proof of honesty fails review. | A green gate on semantically false copy is caught by adversarial review (recorded as the gate's limit). |
| R07 | p95 8.4 ms cited with n=200, machine, date. | Citing "single-digit ms" without method fails. | Reusing the number for a different harness fails. |
| R08 | Register exists and is indexed. | A claim outside the register fails review. | Register entry pointing at a dead check fails CI. |

## P21.9 Conformance profile

`agentid-conformance/P21/v1-core`: P21-R01..R07. `v1-full`: adds R08. Any "honest" or "verified claims" claim requires R01/R03/R05 and the acknowledgment of R06.

## P21.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P21-R01 | `partial` | Today/target labeling is reviewer-checked, not gate-checked (LIMITATIONS: shipped/target labeling in these docs is reviewer-checked, not gate-checked). |
| P21-R02 | `partial` | Certification wording is rejected (LIMITATIONS "claims gate rejected certification/SOC 2 phrasing"; "no market validation"; no customers claimed), but the claims gate is not green repo-wide: the 2026-12-22 run reports FAIL on pre-existing content outside this spec (`docs/pitch/DECK.md`, `docs/pitch/deck.html`, `docs/LIMITATIONS.md`; SPEC-90 §S.5) and no finding in `docs/ideal-state/`. |
| P21-R03 | `partial` | Some honesty phrases are pinned (playground `ux-regressions.test.ts`, 24/24 tests pass per LIMITATIONS); coverage of all phrases is partial. |
| P21-R04 | `partial` | LIMITATIONS is enforced by `check-limitations.sh` + `require-limitations-update.sh` + pre-commit (LIMITATIONS header); the claims-gate leg is not green repo-wide (see R02), so "the claims gate stays green" does not hold today. |
| P21-R05 | `shipped` | `scripts/check-claims.sh` enforces banned vocabulary (LIMITATIONS "Honesty"). |
| P21-R06 | `partial` | The caveat is documented in places (LIMITATIONS 2026-12-12 design-agent pass: the gate enforces banned vocabulary only); consistency is reviewer-checked. |
| P21-R07 | `partial` | The benchmark line carries its method (LIMITATIONS measured-line bullet); as a gate, not enforced. |
| P21-R08 | `partial` | `docs/reference/claims-register.md` exists (cited by LIMITATIONS "Honesty"); currency is partial. |

## P21.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | How do we test semantic overclaim, not just vocabulary? (A reviewer checklist is the current answer.) | Product/docs | Adversarial-review data across releases. |
| 2 | Does every receipt/evidence claim link to a LIMITATIONS entry? | Docs | Claims-register audit. |

---
