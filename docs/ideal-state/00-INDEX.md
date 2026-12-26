# Ideal state: step index

**Read this file first.** It is the only file a step needs to load to decide what to read next.

## How a step runs

1. Read this index. Pick the point you are working on.
2. Open **only** that point's file (plus `00-FRAME.md` once per session if you need the invariants, and `90-CLOSING.md` only for conflicts, ADRs or open questions).
3. Never paste a whole design into the next prompt. Reference the path and the section: `docs/ideal-state/points/P08-one-path.md §5`.
4. Write the step's result back to disk before finishing:
   - per-point work: append to that point's file under `## Deep dive <YYYY-MM-DD>: <topic>`;
   - work spanning points: create `steps/NN-<slug>.md` and link it from the affected rows;
   - decisions: add them to `90-CLOSING.md` §G.2 (ADR register) via the point file.
5. Update the row's **Status** and **Updated** columns below. A step that does not update the index did not finish.

Status values: `designed` (v1 design exists) · `deep-diving` · `revised` · `decided` · `implemented` · `blocked`.

## Files

| File | Contents |
|---|---|
| `VISION.md` | The 21 points, derivation, six invariants, the 10-section template |
| `DESIGN.md` | The compiled v1 design of all points (2026-12-22 snapshot, read-only) |
| `00-FRAME.md` | Design frame: root, customer, invariants as rules, HLD reconciliation, conflict register |
| `points/P01…P21` | One file per point. **Canonical for that point going forward** |
| `90-CLOSING.md` | Coverage ledger, ADRs, open questions, self-audit |
| `SPEC-BRIEF.md` | The normative-spec job definition and 11-section template |
| `SPEC.md` | The compiled normative specification (2026-12-22 snapshot, read-only) |
| `SPEC-00-CONVENTIONS.md` | Normative language, requirement IDs, invariant mapping, versioning |
| `specs/P01…P21` | One normative spec per point. **Canonical for that point going forward** |
| `SPEC-90-CLOSING.md` | Cross-point conflicts, requirement counts, spec ADRs, open questions |

## Specifications

207 requirements in the specification: 190 MUST, 17 SHOULD, 0 MAY. Every point has all 11 spec sections.

**Rev 2026-12-22:** post-adversarial-review revision; dispositions in `reviews/2026-12-22-adversarial-spec-review.md`. Counts are unchanged (no ID added, removed, split or renumbered). P7 and P15 were re-checked with no change required. `SPEC.md` remains the pre-revision 2026-12-22 snapshot (read-only); the files under `specs/` are canonical and now differ from it by this revision.

**Rev 2026-12-22 (round 2):** second fix round after `reviews/2026-12-22-adversarial-spec-re-review.md` (N1-N7). Revised spec files: P1, P2, P3, P4, P5, P9, P11, P13, plus SPEC-00 and SPEC-90. Counts are again unchanged (207 = 190 MUST + 17 SHOULD + 0 MAY). The revised text is a pre-release over the v1.0 snapshot (`SPEC-00-CONVENTIONS.md` §0.10).

**Rev 2026-12-22 (round 3):** third fix round after `reviews/2026-12-22-adversarial-spec-review-pass3.md` (P2-1..P2-8, P3-9..P3-19). Revised spec files: P1, P2, P3, P4, P5, P8, P9, P10, P11, P12, P13, P14, P16, P19, P21, plus SPEC-00 and SPEC-90. Counts are unchanged again (207 = 190 MUST + 17 SHOULD + 0 MAY).

| # | Spec file | Reqs (M/S) | Status | Updated |
|---|---|---|---|---|
| P1 | `specs/P01-mandate-object.md` | 13/1 | revised | 2026-12-22 |
| P2 | `specs/P02-attenuation.md` | 10/1 | revised | 2026-12-22 |
| P3 | `specs/P03-predicates-budgets.md` | 9/1 | revised | 2026-12-22 |
| P4 | `specs/P04-authority-lifecycle.md` | 10/1 | revised | 2026-12-22 |
| P5 | `specs/P05-roles-identities.md` | 7/0 | revised | 2026-12-22 |
| P6 | `specs/P06-attested-identity.md` | 5/1 | revised | 2026-12-22 |
| P7 | `specs/P07-bound-approval.md` | 9/1 | revised | 2026-12-25 |
| P8 | `specs/P08-one-path.md` | 10/1 | revised | 2026-12-25 |
| P9 | `specs/P09-credential-brokering.md` | 10/1 | revised | 2026-12-22 |
| P10 | `specs/P10-canonical-envelope.md` | 10/1 | revised | 2026-12-22 |
| P11 | `specs/P11-decision-semantics.md` | 11/0 | revised | 2026-12-22 |
| P12 | `specs/P12-concurrency-replay.md` | 9/1 | revised | 2026-12-22 |
| P13 | `specs/P13-receipt.md` | 11/1 | revised | 2026-12-22 |
| P14 | `specs/P14-offline-verification.md` | 9/1 | revised | 2026-12-22 |
| P15 | `specs/P15-evidence-lifecycle.md` | 9/0 | specified | 2026-12-22 |
| P16 | `specs/P16-discovery-classification.md` | 9/0 | revised | 2026-12-22 |
| P17 | `specs/P17-activation-dx.md` | 7/1 | revised | 2026-12-22 |
| P18 | `specs/P18-operations.md` | 8/2 | specified | 2026-12-22 |
| P19 | `specs/P19-broker-security.md` | 9/1 | revised | 2026-12-22 |
| P20 | `specs/P20-interoperability.md` | 8/0 | revised | 2026-12-22 |
| P21 | `specs/P21-claim-discipline.md` | 7/1 | revised | 2026-12-22 |

## Review status

| Pass | Verdict | Findings | Report |
|---|---|---|---|
| 1 | BLOCKED | 7 P1, 12 P2, 3 P3 | `reviews/2026-12-22-adversarial-spec-review.md` |
| 2 | PARTIAL | all 22 fixed; 7 new (1 P1, 2 P2, 4 P3) | `reviews/2026-12-22-adversarial-spec-re-review.md` |
| 3 | PASS | no P0/P1; 8 P2 + 11 P3 residual, all closed in round 3 (residual count 0) | `reviews/2026-12-22-adversarial-spec-review-pass3.md` |

The spec is ready to implement against. All pass-3 residuals are closed; dispositions are in the round-3 revision notes of the affected files.

## Points

| # | Point | File | Status | Updated |
|---|---|---|---|---|
| P1 | The mandate is one signed, readable object | `points/P01-mandate-object.md` | designed | 2026-12-22 |
| P2 | Delegation only narrows, provably | `points/P02-attenuation.md` | designed | 2026-12-22 |
| P3 | Typed predicates and budgets are exact | `points/P03-predicates-budgets.md` | designed | 2026-12-22 |
| P4 | Authority has a lifecycle | `points/P04-authority-lifecycle.md` | designed | 2026-12-22 |
| P5 | Principal, agent and approver are distinct signed roles | `points/P05-roles-identities.md` | designed | 2026-12-22 |
| P6 | Agent identity is attested, not declared | `points/P06-attested-identity.md` | designed | 2026-12-22 |
| P7 | Approval is bound, single-use and contextual | `points/P07-bound-approval.md` | implemented | 2026-12-25 |
| P8 | There is exactly one path | `points/P08-one-path.md` | partial | 2026-12-25 |
| P9 | Credentials are brokered just in time | `points/P09-credential-brokering.md` | designed | 2026-12-22 |
| P10 | The envelope is canonical and the executed action is the decided action | `points/P10-canonical-envelope.md` | designed | 2026-12-22 |
| P11 | Decision semantics are explicit and explainable | `points/P11-decision-semantics.md` | designed | 2026-12-22 |
| P12 | Concurrency, replay and crashes are safe | `points/P12-concurrency-replay.md` | designed | 2026-12-22 |
| P13 | The receipt is the decision record | `points/P13-receipt.md` | designed | 2026-12-22 |
| P14 | Anyone can verify offline, and re-derive the verdict | `points/P14-offline-verification.md` | designed | 2026-12-22 |
| P15 | Evidence has a lifecycle | `points/P15-evidence-lifecycle.md` | designed | 2026-12-22 |
| P16 | Tools are discovered and classified, not hand-mapped | `points/P16-discovery-classification.md` | designed | 2026-12-22 |
| P17 | Activation reaches a real denied receipt fast | `points/P17-activation-dx.md` | designed | 2026-12-22 |
| P18 | Operations are bounded and fail closed | `points/P18-operations.md` | designed | 2026-12-22 |
| P19 | The broker is the most privileged component | `points/P19-broker-security.md` | designed | 2026-12-22 |
| P20 | Interoperability is the point | `points/P20-interoperability.md` | designed | 2026-12-22 |
| P21 | Claims never exceed proof | `points/P21-claim-discipline.md` | designed | 2026-12-22 |

## Public claims home

- Claims register: `docs/reference/claims-register.md` (enforced by
  `scripts/check-claims.sh`); conformance claims:
  `docs/reference/conformance-p20.md`, `docs/reference/conformance-p21.md`.

## Two rules for this folder

- **One point per step.** Depth comes from opening one file fully, not from loading all 21 shallowly.
- **Disk is the memory.** If a result is not in a file here, the next step cannot see it.
