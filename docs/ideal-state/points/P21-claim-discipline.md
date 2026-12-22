<!-- Ideal-state point P21. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P21. Claims never exceed proof

**Impact:** supporting. **Invariants touched:** I7.

### 1. Context and root
A trust product's worst failure is a true mechanism described with a false reach: the first incident or audit discredits everything, including the parts that worked. Root: every public claim must be paired with a today/target split and a check, and honesty phrases must be pinned so copy edits cannot drift.

### 2. Target behavior
- Every public claim carries a today/target split and a check (test, gate, or cited artifact).
- No certification, customer or endorsement claim that is not true.
- Honesty phrases are pinned by tests (the playground UX regression tests already pin some).
- LIMITATIONS is updated every task; the claims gate stays green.

### 3. Interfaces and data model
`docs/reference/claims-register.md`; `scripts/check-claims.sh` (vocabulary gate); `scripts/check-limitations.sh`; `scripts/require-limitations-update.sh`; `.githooks/pre-commit`; pinned honesty tests (`playground/.../ux-regressions.test.ts`).

### 4. Invariants
- **W1** Every claim has a check or an explicit target label.
- **W2** Banned vocabulary (certification, unqualified "SOC 2 compliant", "tamper-proof") never ships.
- **W3** Honesty phrases are pinned by executable tests.
- **W4** LIMITATIONS is current for the change.
- **W5** A gate PASS is vocabulary compliance, not honesty proof - stated wherever the gate is cited.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Claim drift in new copy | Pinned tests fail; gate fails |
| New doc bypasses the gate | Findability: one indexed home; review catches |
| Gate passes but the claim is semantically false | Human review + adversarial review; the gate cannot prove semantics |
| Certification word in an honest context | Reword, not weaken (as HLD did) |

### 6. Security and privacy
Threats are reputational and legal rather than cryptographic: overstated compliance, implied customer endorsement, unverified benchmark numbers. Answers: labeled targets, sourced numbers with denominators, no customer names without permission. Privacy: claims must not leak customer details.

### 7. Acceptance tests
Positive: `scripts/check-claims.sh` passes on the repo.
**Negative controls:** a fixture document claiming "SOC 2 certified" or "tamper-proof" must fail the gate; a claim without a today/target label must fail review; a copied benchmark number without its method/denominator must fail the docs review.

### 8. Rollout slices
S1: claims register for the current surface. S2: pinned honesty tests extended per surface. S3: a CI job that runs the gate on every doc change.

### 9. Today vs target
Today [S]: claims gate green, honesty phrases pinned, LIMITATIONS enforced. [P]: semantic honesty is reviewer-enforced, not gate-enforced.

### 10. Open questions
- How do we test semantic overclaim, not just vocabulary? (A reviewer checklist is the current answer.)
- Does every receipt/evidence claim link to a LIMITATIONS entry?

---
