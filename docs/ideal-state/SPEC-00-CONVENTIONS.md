<!-- Specification conventions. Index: 00-INDEX.md. Source: SPEC.md (2026-12-22 snapshot). Read once. -->

# Agentid ideal state: the normative specification

**Status:** **Pre-release** over the `v1.0` 2026-12-22 snapshot (`SPEC.md`), normative; version assignment per §0.10. Derived from the ideal-state design (`DESIGN.md` and the canonical per-point files `points/P01…P21`), `VISION.md`, `SPEC-BRIEF.md`, `docs/LIMITATIONS.md`, `docs/authority-broker/MANIFESTO.md`, and the agent-identity standards matrix and threat model. **Rev 2026-12-22:** `Signature` defined in §0.7 (adversarial review finding 10). **Rev 2026-12-22 (round 2):** version status marked pre-release rather than v1.0 after MUST text changed (re-review N4). **Rev 2026-12-22 (round 3):** §0.2 says how the `T-P#-R##` test IDs are carried by the requirement row and its §8 vector row (pass-3 P3-17).
**Authority:** normative contract for any conforming agentid implementation. It is not a summary of the design; where the design is ambiguous or contradictory, the conflict is recorded and resolved here (see §S.1; inherited conflicts are cited inline as C1-C5).
**Companions:** `SPEC-BRIEF.md` (template), `00-FRAME.md` (design frame, invariants as rules, conflict register C1-C5), `90-CLOSING.md` (coverage ledger, ADR register A1-A8, open questions).
**Does not claim:** any capability not labeled `shipped` here. This document changes no code. Today labels are sourced only from `docs/LIMITATIONS.md` or the HLD §9 today ledger; everything else is `target`.

---

# §0. Conventions

## 0.1 Normative language

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY, and OPTIONAL are to be interpreted as described in RFC 2119 and RFC 8174, and only when they appear in all capitals. Lower-case "must" in prose is descriptive.

A requirement phrased as MUST (or MUST NOT) is binding on a conforming implementation. A requirement phrased as SHOULD is binding unless the implementation documents a reason to deviate. A requirement phrased as MAY grants an option; an implementation chooses one behavior and documents it.

## 0.2 Requirement and test identifiers

- Requirement IDs have the form `P#-R##` (e.g. `P8-R03`), numbered per point. IDs are permanent: a withdrawn requirement keeps its ID and is marked `WITHDRAWN` with the reason; IDs are never reused or renumbered.
- Every requirement row carries its test ID `T-P#-R##` in the Test column. That ID names the requirement's §8 vector row as a whole: the positive case is `T-P#-R##`, the negative control is `T-P#-R##-N`, and the adversarial case is `T-P#-R##-A`. The suffixes are not repeated in the §8 tables; the row belongs to the ID.
- A MUST without at least one positive test and one negative control is a wish and does not belong: such an item is moved to the point's open questions or deleted.
- The negative control is the test that must FAIL against a plausible wrong implementation (e.g. the historical action-list × system-list intersection bug). A suite that passes against the mutated implementation proves nothing.

## 0.3 Invariants I1-I7

Every requirement maps to exactly one primary invariant:

| ID | Invariant | One-line rule | Source |
|---|---|---|---|
| **I1** | Non-bypassability | No consequential effect without passing the decision point; coverage is claimed only for a proven coverage set. | VISION §0 |
| **I2** | Attenuation only | Authority narrows along delegation and configuration lineage, never widens. | VISION §0 |
| **I3** | External judgment | The decision runs outside the trust domain of the thing decided about; the agent cannot read or write the gate's config, keys or binary. | VISION §0 |
| **I4** | Bound consent | Human approval binds the exact action (envelope digest + mandate chain head), not a description. | VISION §0 |
| **I5** | Custody | Credentials that cause the effect never enter the agent process; a lease exists only after an allow. | VISION §0 |
| **I6** | Portable proof | Evidence verifies from artifacts alone, offline, without trusting the producer; the verifier reports what it did not check. | VISION §0 |
| **I7** | Fail-closed honesty | Default deny; indeterminate denies; unknown consequential capability gets approval or denial, never allow; public claims never exceed proven behavior. | VISION §0 |

*Spec note:* VISION §0 says "six invariants" but enumerates seven (I1-I7). This spec treats the enumeration as normative: there are seven, labeled I1-I7. The MANIFESTO's six must-haves map onto them: credential custody = I5; external enforcement = I1 + I3; per-action mandate = I2; bound approval = I4; portable evidence = I6; fail-closed defaults = I7.

## 0.4 Today/target labels

| Label | Meaning | Sourcing rule |
|---|---|---|
| `shipped` | Implemented and exercised in agentid-core today. | Must be stated in `docs/LIMITATIONS.md` (or HLD §9 where LIMITATIONS is silent). |
| `partial` | A mechanism exists but does not cover the full requirement. | Same; the gap must be named in LIMITATIONS. |
| `target` | Designed here, not shipped. | Default when no today source exists. |

Never optimistic: a `partial` never reads as `shipped`; a pending state never reads as complete. Where LIMITATIONS and the HLD disagree, LIMITATIONS wins and the disagreement is recorded (§S.1). A requirement may carry different labels for different sub-clauses; §10 of each point lists them per requirement ID.

## 0.5 Design references

The "Design" column in requirement tables uses `DESIGN §X P# §n`, referring to `docs/ideal-state/DESIGN.md` part (B: authority P1-P4, C: actors P5-P7, D: enforcement P8-P12, E: evidence P13-P15, F: operating P16-P21), point, and section n (1-10). The per-point file `points/P##-*.md` is the canonical projection of the same content; the mapping is stable because the point files mirror DESIGN's structure.

## 0.6 Terminology

| Term | Definition |
|---|---|
| **Mandate** | The signed, versioned, human-readable statement of a principal's intent for one agent. The only source of authority policy (P1). |
| **Mandate bundle** | The deterministic compiled output of a mandate: delegations, profile, classifications, lease policies, approval routes, lifecycle rules, with a provenance index. |
| **Envelope** | The canonical typed representation of one exact action (actor, tool, arguments, resource, context) that the decision is made on and the execution is checked against (P10). |
| **Decision point / gate** | The component, outside the agent's trust domain, that evaluates an envelope against a mandate and returns a verdict. |
| **Broker** | The decision point plus credential custody: it holds downstream credentials and executes or leases only after an allow (P9). |
| **Receipt** | The signed, hash-chained decision record for one verdict (P13). |
| **Coverage set** | The declared set of paths/effects over which non-bypassability is claimed, with a proof grade G1-G4 (P8). |
| **Projection** | A compiled, narrowing per-harness artifact derived from a mandate, carrying the mandate digest and a provenance index (P1, conflict C4). |
| **Principal** | The human or organization authority originates from. |
| **Agent** | The workload acting; its identity is attested, not declared (P6). |
| **Approver** | A human authorized to approve a class of action; a signed approval proves a key signed, a trusted approver additionally requires a registry check (P7). |
| **Attestation** | Evidence about the agent workload's identity and integrity, verified at decision time (P6). |
| **Status list** | A signed, versioned revocation artifact consulted within a declared max-age (P4). |
| **Anchor** | An external timestamp over a chain head or artifact digest; optional strengthening, never required for offline verification (P14, P15). |
| **Evidence bundle** | The portable artifact set (receipts, chain, mandate/delegation material, verifier inputs) a third party verifies offline (P14). |
| **Verifier** | The program that checks a bundle and re-derives the verdict, reporting exactly what it did not check. |
| **Fail-closed** | On error, ambiguity or unavailability, the outcome is deny or an approval request, never allow. |
| **Indeterminate** | A three-valued evaluation result meaning "cannot decide"; it always denies a consequential action (P3). |
| **Unknown** | A receipt/downstream outcome meaning the effect may or may not have happened; it is a reconciliation state, never a success (P12, P13). |
| **Consequential** | An effect that changes state beyond the agent's own scratch space: write, spend, deploy, delete, export, privilege (P16). |
| **Irreversible effect class** | spend, delete, deploy, privilege, export - never shadowed (conflict C1, P17). |

## 0.7 Notation and encodings

- Time: RFC 3339 in UTC, seconds precision minimum; a naive or non-UTC time is invalid in a signed field.
- Money: integer minor units with an explicit currency unit (e.g. `USD-minor`); floating point is never used for money.
- Digests: SHA-256, lowercase hex, prefixed by object kind (`rcp_`, `env_`, `md_`, `bdl_`).
- Signatures: `Signature {alg: string, kid: string, value: base64url(bytes)}` is the shared signed-artifact type used by P1, P2, P4, P13 and P15. ES256 (P-256) primary, ML-DSA-65 post-quantum leg; the algorithm is fixed per kid (P19-R07); a receipt declaring a pending PQ leg is never plain valid (P13).
- Canonicalization: RFC 8785 JSON Canonicalization Scheme for JSON objects unless a point states a stricter typed serialization (P10).
- Field names in schemas are normative; field ordering is not (canonicalization sorts).

## 0.8 Conformance profiles

Conformance is claimed per point and per level:

- `agentid-conformance/P#/v1-core`: all MUST requirements of that point pass.
- `agentid-conformance/P#/v1-full`: all MUST and SHOULD requirements of that point pass.

An implementation MUST NOT claim a point's conformance without publishing: the spec version, the point, the level, the test evidence per requirement ID, and the today/target labels for anything it does not implement. Claiming `full` while skipping a SHOULD without a documented deviation is a false claim.

## 0.9 Precedence

1. `docs/LIMITATIONS.md` for every "today" statement.
2. This specification for normative behavior.
3. `DESIGN.md` / point files for design intent.
4. The HLD (`docs/architecture/ideal-state-design.md`) for earlier design detail.

A conflict between 2 and 3/4 is resolved in §S.1 and inline. A conflict between 1 and anything is resolved in favor of 1.

## 0.10 Versioning of this specification

The spec is versioned `MAJOR.MINOR`. Adding a requirement, changing a MUST, or changing a data-model field is a MAJOR change; editorial clarification and new test vectors are MINOR. Requirement IDs are permanent across versions. An implementation claims conformance against one exact spec version and MUST re-claim after a MAJOR change. Deprecated requirements are marked `DEPRECATED` (still binding for one MAJOR) before withdrawal.

The 2026-12-22 adversarial-review revisions changed MUST text, which is a MAJOR change under this rule. The revised files under `specs/` are therefore published as a **pre-release**: `v1.0` continues to name the read-only 2026-12-22 snapshot (`SPEC.md`), and the next numbered version (MAJOR, since MUST text changed) is assigned when an implementation first claims conformance against it. No conformance claim may cite `v1.0` for the revised text.

## 0.11 Scope of the whole spec

In scope: the authority broker as a normative product: mandate and delegation, actors, enforcement, evidence, and operations. Out of scope: the commercial operator layer's internals (it consumes the same contracts), any hosted service required for verification (forbidden by I6), model behavior, prompt-injection prevention (bounded impact only), and multi-org federation (single trust domain).

---
