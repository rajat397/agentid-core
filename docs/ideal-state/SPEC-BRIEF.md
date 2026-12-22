# Specification brief: the authority broker, normative design

**Status:** spec brief v0.1, 2026-12-22. Input to the `design-agent`.
**Sources:** `VISION.md` (the 21 points), `DESIGN.md` (the v1 design), `00-INDEX.md` (the per-point working protocol), `docs/authority-broker/MANIFESTO.md`, `docs/LIMITATIONS.md`.
**Output:** `docs/ideal-state/SPEC.md`, one normative specification per point, split afterwards into `specs/P##-*.md`.

## What a specification is here

A specification is a **normative contract**: what any conforming implementation must do, independent of this one, testable by a third party. It is not a summary of the design. It states rules with stable IDs, defines the data it operates on, the states it moves through, the errors it must produce, and the tests that prove it.

Normative language: RFC 2119/8174 (`MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`, `MAY`). A `MUST` without a test is a wish and does not belong.

## Per-point template (all 21 points, P1-P21)

1. **Scope and conformance target.** What this spec governs, what it does not, and who must conform (broker implementation, verifier, mandate compiler, adapter).
2. **Normative requirements.** A table of `P#-R##` rows: level (MUST/SHOULD/MAY), requirement statement, rationale (one line), invariant (`I1`-`I7`), acceptance test ID. Requirements must be atomic, unambiguous and independently testable. Negative requirements (`MUST NOT`) are explicit wherever a bad implementation is plausible.
3. **Data model.** Language-neutral schema (JSON Schema style or typed field tables) for the objects this point defines: fields, types, required/optional, constraints, versioning. Reference existing types where DESIGN.md names them.
4. **State machines.** States, transitions, guards and terminal states for anything stateful (mandates, approvals, receipts, leases, revocation). Unknown state transitions MUST fail closed.
5. **Error taxonomy.** Error codes, when they fire, and the fail-closed mapping (deny / approval / retryable / terminal). No error may map to allow.
6. **Security considerations.** The threats specific to this point, including the ones this spec does not mitigate.
7. **Privacy considerations.** What personal or sensitive data may appear, and what MUST be excluded or hashed.
8. **Test vectors.** Per requirement: one positive case and one negative control (the wrong implementation must fail). Include at least one adversarial case per point.
9. **Conformance profile.** The subset a third-party implementation must pass to claim this point, and what it may not claim without it.
10. **Today vs target.** Per requirement: `shipped` / `partial` / `target`, sourced from `LIMITATIONS.md` or the HLD's today ledger. Never optimistic.
11. **Open questions.** Owned, with what evidence would settle them.

## Hard rules

- Every requirement maps to an invariant `I1`-`I7` and to a DESIGN.md section.
- No invented metrics, customers, certifications or endorsements.
- Unknown consequential capability MUST resolve to approval or denial, never allow.
- The specification is implementation-neutral, but it must be implementable in Go without naming Go-only constructs in normative text.
- Prefer a small, exact set of requirements over a large vague set. If two requirements conflict, record the conflict and resolve it explicitly.
- Depth proportional to impact: P1, P2, P8, P9, P10, P11, P12, P13 and P14 carry the normative core. Every other point still gets all 11 sections, not a stub.
- Do not restate DESIGN.md prose. Derive the rules from it.
