<!-- Specification closing (conflicts, counts, ADRs, open questions). Index: 00-INDEX.md. Source: SPEC.md (2026-12-22 snapshot). -->

# §S. Closing

**Rev 2026-12-22:** C1 and SC-6 updated; canonical owners for duplicated rules recorded; counts unchanged after the adversarial-review fixes (adversarial review findings 4, 12, 16, 21).

**Rev 2026-12-22 (round 2):** shared-type ownership rows added (Lease, ApprovalRequest/ApprovalDecision, PrincipalRef, ApproverRef); count source reworded to the per-point files; no count changed (re-review N2, N5).

**Rev 2026-12-22 (round 3):** C2 scopes key-overlap to online checks; the §8 test-ID statement matches SPEC-00 §0.2; the gate record stays as run and P21 labels the claims-gate rows `partial`; no count changed (pass-3 P2-3, P2-7, P3-17).

## S.1 Cross-point conflicts and their resolutions

Inherited from the design frame (`00-FRAME.md §A.5`), each now carrying the spec requirement that resolves it:

| ID | Conflict | Resolution in this spec |
|---|---|---|
| **C1** | Non-bypassability (I1) vs shadow-first rollout | Path property is binary and prior (P8-R01); shadow is an enforcement level inside a covered path, time-boxed, advisory, and forbidden on irreversible classes (P8-R06, P17-R04). P11-R10 scopes the only-allow-executes client contract to enforce mode and requires a shadow receipt naming the advisory verdict and trial authority for any forwarded would-deny action. Shipped shadow is looser (LIMITATIONS F3); the spec rule is `target` and labeled so. |
| **C2** | Instant revocation (P4) vs offline verification (P14, I6) | Two separate claims, never merged: online current authority bounded by bundle TTL + status max-age + skew (P4-R02/R03); offline historical validity with reported status age and `VALID_AT_DECISION_TIME` past max-age (P4-R08, P14-R06). "Instant" means next call within the declared bound. The key-rotation overlap bound is also an online rule (P4-R05): offline historical verification uses pinned published keys (P19-R03). |
| **C3** | Approval experience vs "no approval UI" | The product surface is the signed approval artifact and its binding contract (P7-R01..R09); channel adapters deliver it. A minimal authenticated review endpoint is a fallback, never a console. |
| **C4** | One mandate object vs projections and the legacy three-file config | Mandate is the sole source; projections are ⊆ and carry the mandate digest + provenance index (P1-R09); legacy config is import-only (P1-R14). |
| **C5** | Custody vs static-key-only downstreams and host-level bypass | Broker holds/injects static keys and never claims downstream-enforced scope (P9-R05); non-bypassability is graded and claimed only where the coverage predicate holds (P8-R01/R02). |

Spec-level conflicts found while deriving the rules:

| ID | Conflict | Resolution |
|---|---|---|
| **SC-1** | VISION §0 says "six invariants" but enumerates seven (I1-I7); the MANIFESTO lists six must-haves. | The enumeration is normative: seven invariants I1-I7 are used throughout. The MANIFESTO's six must-haves map onto them: custody = I5; external enforcement = I1 + I3; the rest one-to-one. Recorded in §0.3. |
| **SC-2** | The receipt body digest includes `issued_at` (evidentiary time), while the bundle digest must exclude `issued_at` and signatures. | They are different objects with different purposes: the bundle digest identifies *policy content* (P1-R06), the receipt body digest identifies *the decision record including when it was made* (P10-R05, P13-R03). Both rules coexist and a test pins each direction. |
| **SC-3** | LIMITATIONS F2 records that replay namespaces are separate (in-memory ledger, `O_EXCL` markers, SQLite approval store), while P12 requires atomic consumption before the effect. | The spec does not mandate one store; it mandates per-key atomicity, the ordering intent → consume → execute → append, and ancestor-atomic budget reservation in one transaction (P12-R01/R04, P2-R05). Separate namespaces are permitted only if each key's reserve is atomic and the ordering holds; a nil store for consequential production paths is forbidden (P12-R08). Today's separate-store fact is labeled in P12 §10. |
| **SC-4** | Shipped shadow forwards denied non-S2-01 actions (LIMITATIONS F3), while P8-R06 forbids shadow on uncovered paths and irreversible classes. | The spec is deliberately stricter than shipped behavior. P8-R06 is labeled `partial`/design in P8 §10; no today claim is made for the bound. |
| **SC-5** | P14 requires re-deriving the verdict, but receipts do not carry every input a stateful predicate needs (open question). | Re-derivation is normative only over inputs recorded in the bundle. An input that is needed but absent is `not_checked` with a reason and can never yield VERIFIED (P14-R02/R03/R09). Claiming full re-derivation ("P14 V3") waits for the input-set question. |
| **SC-6** | A path can be G1 (custody) while an operator claims "non-bypassable". | The coverage predicate requires NoAlternateCredential and ConfigIntegrity as well as Custody (P8-R01). G1 alone permits only "custody", never I1 (P8-R02). The normative G1-G4 ladder is P8 §3 and is the single ladder for this conflict. |
| **SC-7** | P2-R03 states `cosign_above` child threshold ≥ parent threshold; a reader may think a higher threshold is a *wider* grant. | A higher co-sign threshold adds approval obligations, so it is narrower. The rule direction is stated with that rationale, and a vector pins both directions (T-P2-R03). |
| **SC-8** | VISION P3 says "cross-language vectors pass" while the founder directed Go-only (R38). | Vectors are language-neutral test data any future implementation can consume (P3-R10, P20-R02). No second-language verifier is claimed today. |

## S.2 Requirement coverage counts

Counted from the requirement tables in the per-point spec files `specs/P01…P21` (zero MAY):

| Point | MUST | SHOULD | MAY | Total |
|---|---|---|---|---|
| P1 | 13 | 1 | 0 | 14 |
| P2 | 10 | 1 | 0 | 11 |
| P3 | 9 | 1 | 0 | 10 |
| P4 | 10 | 1 | 0 | 11 |
| P5 | 7 | 0 | 0 | 7 |
| P6 | 5 | 1 | 0 | 6 |
| P7 | 9 | 1 | 0 | 10 |
| P8 | 10 | 1 | 0 | 11 |
| P9 | 10 | 1 | 0 | 11 |
| P10 | 10 | 1 | 0 | 11 |
| P11 | 11 | 0 | 0 | 11 |
| P12 | 9 | 1 | 0 | 10 |
| P13 | 11 | 1 | 0 | 12 |
| P14 | 9 | 1 | 0 | 10 |
| P15 | 9 | 0 | 0 | 9 |
| P16 | 9 | 0 | 0 | 9 |
| P17 | 7 | 1 | 0 | 8 |
| P18 | 8 | 2 | 0 | 10 |
| P19 | 9 | 1 | 0 | 10 |
| P20 | 8 | 0 | 0 | 8 |
| P21 | 7 | 1 | 0 | 8 |
| **Total** | **190** | **17** | **0** | **207** |

Every MUST's test ID `T-P#-R##` has a §8 vector row carrying its positive case, its negative control (`-N`) and its adversarial case (`-A`), per SPEC-00 §0.2. All 21 points are complete against the 11-section template; none is a stub.

The 2026-12-22 adversarial-review revision changes no requirement ID: nothing was added, removed, split or renumbered (finding 16 is resolved by delegating the receipt-digest clause to the existing P13-R03, not by a new ID). The round-2 and round-3 fix passes also change no ID. Totals remain 190 MUST / 17 SHOULD / 0 MAY / 207.

Canonical owners for rules stated in more than one point (adversarial review finding 21; the other occurrences are cross-references):

| Concept | Canonical owner | Cross-references |
|---|---|---|
| Dev signer/attestor rejection in production | P6-R01 | P8-R04, P17-R06, P19-R01 |
| No downstream secret in the agent process | P9-R01 | P8-R03 |
| Reserved authority keys (list and stripping) | P10-R02 (+ §P10.3 list) | P5-R02, P5 §3, P8-R08 |
| Approval binds the envelope digest | P7-R02 | P10-R08 |
| Receipt exceptions (signer-down, bounded reads) | P13-R01 | P11-R09, P4 LC-E004 |
| Shared `Signature` type | SPEC-00-CONVENTIONS §0.7 | P1, P2, P4, P13, P15 |
| `Lease` type | P9 §3 | P4 §3 (expiry/status/overlap lifecycle rules on it) |
| `ApprovalRequest` / `ApprovalDecision` | P7 §3 | P5 §3 (the `ApproverRef` field), P11, P12 |
| `PrincipalRef` | P5 §3 | P1 §3 (`principal`), P2 §3 (`subject`), P4 §3 (kill-switch actors), P13 §3 |
| `AgentRef` | P5 §3 | P2 §3 (`actor`), P13 §3 (`actor`) |
| `ApproverRef` | P5 §3 | P7 §3 (approval `approver` field) |
| Receipt body digest includes `issued_at` | P13-R03 | P1-R06 (bundle digest excludes it), SC-2 |

## S.3 ADR register for this specification

These are decisions this spec makes that the design did not already pin. Each follows: decision - alternatives - consequences - confidence - reversibility - reevaluation trigger. They extend the design's A1-A8 (`90-CLOSING.md §G.2`), which are adopted as normative inputs.

- **SP-1 - Seven invariants.** Use I1-I7 as enumerated, despite VISION's "six". *Alternatives:* merge two invariants to make six (loses I5 or I6 as first-class). *Consequences:* stable mapping for every requirement. *Confidence:* high. *Reversibility:* one-way (IDs appear in requirements). *Reevaluate:* never; a later change is a MAJOR spec version.
- **SP-2 - Requirement ID permanence and conformance levels.** IDs never reused; `v1-core`/`v1-full` per point. *Alternatives:* renumber on each edit (untraceable evidence). *Consequences:* stable evidence references across versions. *Confidence:* high. *Reversibility:* one-way. *Reevaluate:* if a second conformance body wants a different scheme.
- **SP-3 - Design reference form.** `DESIGN §X P# §n` rather than line numbers. *Alternatives:* line numbers (rot on every edit). *Consequences:* stable references. *Confidence:* high. *Reversibility:* two-way. *Reevaluate:* if DESIGN is split.
- **SP-4 - Today labels only from LIMITATIONS.** Anything not sourced there is `target`. *Alternatives:* trust README or code comments. *Consequences:* conservative labels, some real capability labeled target. *Confidence:* high. *Reversibility:* two-way (relabel with evidence). *Reevaluate:* each time LIMITATIONS is updated.
- **SP-5 - Bounded re-derivation.** Re-derivation applies only to recorded inputs; missing inputs force `not_checked`/UNVERIFIED. *Alternatives:* require the full snapshot (larger bundles) or allow assumption (dishonest). *Consequences:* V3 claims are conditional. *Confidence:* medium. *Reversibility:* two-way (extend the bundle). *Reevaluate:* when the stateful-predicate input set is settled.
- **SP-6 - Shadow bounds are normative ahead of implementation.** P8-R06 stands even though shipped shadow is looser. *Alternatives:* codify shipped behavior (makes I1 a slogan). *Consequences:* a gap labeled partial until implemented. *Confidence:* medium-high. *Reversibility:* one-way once externally cited. *Reevaluate:* on denial-data evidence that the bound loses measurement value.
- **SP-7 - No exactly-once claim as a requirement.** P12-R06 makes the *absence* of the claim normative: at-most-once authorization only. *Alternatives:* claim exactly-once with reconciliation caveat (dishonest, unprovable). *Consequences:* `unknown` is a permanent first-class outcome. *Confidence:* high. *Reversibility:* one-way. *Reevaluate:* never; extend reconciliation instead.
- **SP-8 - Conformance claims must publish vectors.** A claim names spec version, point, level, per-requirement evidence, and its today/target labels. *Alternatives:* badge-only claims (unfalsifiable). *Consequences:* more work per claim, less overclaiming. *Confidence:* high. *Reversibility:* two-way. *Reevaluate:* if an external conformance program defines a stricter format.
- **SP-9 - Policy validity is not installability.** A mandate is policy-valid when its schema, grants, deny clauses, approvals, caps, windows, stage ceiling, provenance and trust-source rules are well formed; it is installable when it is policy-valid and carries trust - `trust_source: authored`, or `inherited` with anchors exactly matching the operator baseline. `approver_registry`, `principal.issuer` and `trust_source` are therefore installability requirements, not policy-validity requirements (P1-R01), and a non-installable mandate is never enforced. *Alternatives:* require trust for every v1 mandate (the P1-T interim rule: no policy preview, and generators are pushed to invent trust); treat a trust-free mandate as installable (the gate would enforce anchorless authority). *Consequences:* a draft can be reviewed, signed and marked without being enforceable; the marker travels inside the signed bundle policy, so it cannot be dropped or flipped without breaking the digest, and the gate refuses it; a draft whose trust is complete is installable. *Confidence:* high. *Reversibility:* two-way while no users exist (the marker is an extra signed member, not a schema version bump). *Reevaluate:* when an external conformance body fixes the mandate schema, or when a draft workflow needs a distinct artifact type rather than a marker.

## S.4 Consolidated open questions with owners

Cross-point questions (duplicates from per-point lists are merged; each point's own list remains authoritative there):

| # | Question | Owner | Needed before |
|---|---|---|---|
| 1 | Canonical form contract: JCS vs custom typed form (a one-way door like D6)? | Evidence/formats | Format v2 |
| 2 | Original-envelope retention: refs+digest vs encrypted body? | Evidence | `envelope_digest` recompute |
| 3 | HA-safe consumption store (CAS KV, Postgres advisory locks, single-writer log)? | Gate/persistence | HA |
| 4 | Unit registry contents and governance? | Policy/types | Cross-harness packs |
| 5 | Lease granularity per-call vs per-session? | Broker | Roadmap step 3 |
| 6 | Production attestor default (SPIRE/mTLS/cloud)? | Platform | Any P6 production claim |
| 7 | Push vs pull status distribution per deployment? | Control-plane | Roadmap step 7 |
| 8 | Downstream-included allow-path latency budget? | Evidence-plane | Roadmap step 5 |
| 9 | Egress-control feasibility in target deployments? | Platform | G3 claims |
| 10 | Re-derivation input set for stateful predicates? | Evidence | P14 V3 claim |
| 11 | Which buyer opens the wallet first (security, platform, compliance)? | Founder/product | Next 10 conversations |
| 12 | Numeric autonomy-promotion bars? | Control-plane | Roadmap step 6 |
| 13 | External TSA selection and root distribution? | Evidence/ops | Real anchoring |
| 14 | Approval channel reference transport? | Approvals | Trusted-approver rollout |
| 15 | Semantic-overclaim testing beyond vocabulary? | Product/docs | P21 target completion |
| 16 | Multi-region evidence chains (D4 deferred)? | Architecture | Second region |

## S.5 Self-audit

- **Trade-offs (invariant family 1):** every core point states a rejected alternative in its scope or table rationale; conflicts C1-C5 and SC-1..SC-8 name both sides.
- **Quantified NFRs (3, 15):** only one measured latency travels (deny p95 8.4 ms, n=200, one laptop, 2026-12-12, method with the number in P18); all budgets not measured are labeled target or TBD-with-owner.
- **Failure rows consistent with durability (7, 30):** spool-full fails closed; `unknown` is never success; `pending_pq` is never plain valid; no error code maps to allow.
- **Measurement integrity (25, 39, 40):** numbers carry their method and denominator; private payloads are compared by digest, never content.
- **Reversibility labels on decisions (22):** SP-1..SP-8 each carry one.
- **ADR completeness (8):** each SP entry has alternatives, consequences, confidence, and a trigger.
- **Criteria, baselines, dates, owners (9):** open questions carry owners and "needed before" gates; no dates are invented; the only dated measurement is cited with its date.
- **Persona/scenario trace (62) and vision trace:** all 21 VISION points are specified; every requirement maps to an invariant and a DESIGN section; no vision element is omitted.
- **Present-tense re-verification:** no code was executed for this document. Today statements come from `docs/LIMITATIONS.md` as read on 2026-12-22; they are not independently re-tested here.
- **Gates run (2026-12-22 revision, stands for round 3; superseded 2026-12-26):** `scripts/check-claims.sh` was run from the repo root after the fixes. It reported FAIL on pre-existing content outside this spec (`docs/pitch/DECK.md`, `docs/pitch/deck.html`, `docs/LIMITATIONS.md`) and no finding in `docs/ideal-state/`. P21 §10 therefore labeled its claims-gate rows `partial`, scoped to `docs/ideal-state/`. It is a vocabulary gate, not honesty proof: its result neither proves nor disproves this spec's correctness, and no gate covers semantic spec correctness. (Update 2026-12-26: the gate is green repo-wide — see specs/P21-claim-discipline.md Rev P21-A; this paragraph is retained as the historical record.)
