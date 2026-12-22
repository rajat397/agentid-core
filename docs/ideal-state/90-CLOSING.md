<!-- Ideal-state design closing (coverage, ADRs, open questions, self-audit). Index: 00-INDEX.md. Source: DESIGN.md (2026-12-22 snapshot). -->

# G. Closing

## G.1 Coverage ledger

| Point | Impact | All 10 sections | Status |
|---|---|---|---|
| P1 | core | yes | designed |
| P2 | core | yes | designed |
| P3 | supporting | yes | designed |
| P4 | supporting | yes | designed |
| P5 | supporting | yes | designed |
| P6 | supporting | yes | designed |
| P7 | supporting | yes | designed |
| P8 | core | yes | designed |
| P9 | core | yes | designed |
| P10 | core | yes | designed |
| P11 | core | yes | designed |
| P12 | core | yes | designed |
| P13 | core | yes | designed |
| P14 | core | yes | designed |
| P15 | supporting | yes | designed |
| P16 | supporting | yes | designed |
| P17 | supporting | yes | designed |
| P18 | supporting | yes | designed |
| P19 | supporting | yes | designed |
| P20 | supporting | yes | designed |
| P21 | supporting | yes | designed |

**21 of 21 designed, zero partial.** Depth is unequal by intent (core points carry more mechanism), but no point is a stub.

## G.2 Decision records proposed by this design

These extend (and sometimes supersede parts of) the HLD's D1-D12. Format: decision, alternatives, consequences, confidence, reversibility, reevaluation trigger.

- **A1 - Shadow is bounded by custody and irreversibility.** Shadow trials run only on covered paths (P8) and never for spend/delete/deploy/privilege/export; they are time-boxed and reported as advisory, not enforced. *Alternatives:* unlimited shadow (measurement) or no shadow (blind enforcement). *Consequences:* less shadow data on irreversible classes; I1 stays honest. *Confidence:* medium. *Reversibility:* two-way (policy). *Reevaluate:* when denial data shows shadow on reversible effects predicts enforce false positives.
- **A2 - Current authority and historical validity are separate claims.** Online: next-call revocation bounded by max-age. Offline: validity at decision time + reported status age. *Alternatives:* one merged claim (impossible offline) or dropping offline revocation reporting. *Consequences:* two public sentences instead of one; the verifier prints `VALID_AT_DECISION_TIME`. *Confidence:* high. *Reversibility:* one-way (customer-facing semantics). *Reevaluate:* never silently; only by a superseding ADR.
- **A3 - The approval product surface is the signed artifact, not a UI.** Channel adapters and a minimal authenticated review endpoint; no console. *Alternatives:* build an approval UI (scope creep, auth liability) or no approval surface (channel-only, unverifiable). *Confidence:* high. *Reversibility:* two-way. *Reevaluate:* if ticket/IdP integrations cannot express dual control.
- **A4 - Mandate is the sole source; projections carry its digest.** Legacy three-file config is import-only. *Alternatives:* projection as a second source (drift) or no projections (per-harness over-grant). *Confidence:* high. *Reversibility:* one-way for digest lineage. *Reevaluate:* on a second distribution format.
- **A5 - Non-bypassability is graded G1-G4 and claimed only as proven.** The coverage report is a defect ledger. *Alternatives:* a binary claim (dishonest at G1-G2) or no claim (no product). *Confidence:* medium-high. *Reversibility:* one-way once externally used. *Reevaluate:* when egress control is standard in target deployments.
- **A6 - The verifier reuses the gate's sans-IO decision core.** *Alternatives:* an independent second implementation (stronger independence, double cost) or verifier-only re-derivation (divergence risk). *Consequences:* re-derivation is literal, but a shared bug is shared. *Confidence:* medium. *Reversibility:* two-way (internal). *Reevaluate:* if an external implementer wants the format (P20) - then independence comes from them.
- **A7 - Budgets reserve atomically across ancestors.** *Alternatives:* post-hoc sum (over-spend under concurrency). *Confidence:* high. *Reversibility:* two-way. *Reevaluate:* if reservation contention dominates at fleet scale.
- **A8 - `unknown` is a first-class receipt outcome.** *Alternatives:* force succeeded/failed (lies). *Consequences:* reconciliation is explicit work. *Confidence:* high. *Reversibility:* one-way (evidence semantics). *Reevaluate:* never; extend only.

## G.3 Open questions with owners

| # | Question | Owner | Needed before |
|---|---|---|---|
| 1 | Which buyer opens the wallet first (security, platform, compliance)? | Founder/product | Next 10 conversations |
| 2 | Lease granularity: per-call vs per-session | Broker | Roadmap step 3 |
| 3 | Status distribution: push vs pull per deployment | Control-plane | Roadmap step 7 |
| 4 | Multi-region evidence chains (D4 deferred) | Architecture | Second region |
| 5 | Numeric autonomy-promotion bars | Control-plane | Roadmap step 6 |
| 6 | Production attestor default (SPIRE/mTLS/cloud) | Platform | Any production claim for P6 |
| 7 | HA-safe consumption store | Gate/persistence | HA |
| 8 | Allow-path latency budget (downstream included) | Evidence-plane | Roadmap step 5 |
| 9 | Egress-control feasibility in target deployments | Platform | G3 claims |
| 10 | Verdict re-derivation inputs for stateful predicates | Evidence | Claiming P14 V3 |
| 11 | Approval channel reference transport | Approvals | Trusted-approver rollout |
| 12 | Semantic-overclaim testing beyond vocabulary | Product/docs | P21 target completion |
| 13 | External TSA selection and root distribution | Evidence/ops | Real anchoring |
| 14 | Unit registry for typed values | Policy/types | Cross-harness packs |

## G.4 Vision trace

Every VISION point lands: P1 §B, P2 §B, P3 §B, P4 §B, P5 §C, P6 §C, P7 §C, P8 §D, P9 §D, P10 §D, P11 §D, P12 §D, P13 §E, P14 §E, P15 §E, P16 §F, P17 §F, P18 §F, P19 §F, P20 §F, P21 §F. No vision element is omitted; the six invariants are mapped in §A.2; the customer segments in §A.1; the standards and threat sources in §A.3 and P20/P19.

## G.5 Self-audit (design-invariant families)

- **Trade-offs (1):** each core point names at least one serious alternative (P2, P8, P9, P10, P12, P14, P1).
- **Quantified NFRs (3, 15):** measured deny-path p95 8.4 ms with its denominator and machine; revocation bound formula; receipt sizes. Anything unmeasured is labeled target or TBD-with-owner.
- **Failure rows consistent with durability (7, 30):** spool-full fails closed; `unknown` never reads as success; no row contradicts a durability promise.
- **Measurement integrity (25, 39, 40):** the benchmark's n and method travel with it; simulation is production-weighted by construction; private payloads are compared by digest/shape, not content.
- **Reversibility labels (22):** A1-A8 carry them.
- **ADR completeness (8):** A1-A8 have alternatives, consequences, confidence, trigger.
- **Criteria/baselines/dates/owners (9):** open questions have owners; phase gates cite baselines to be measured in the shadow window; no dates are claimed.
- **Persona/scenario trace (62):** §A.1 personae each map to points; P17 covers the first-run path.
- **Cost arithmetic:** recomputed from the measured receipt sizes - 10k/day × 6.1-6.4 KB = 61-64 MB/day; 100k/day × 6.1-6.4 KB = 610-640 MB/day; ×365 ≈ 22-23 GB/yr and ≈ 223-234 GB/yr dual-signed. This is arithmetic on a measured unit size, not a customer measurement.
- **Present-tense re-verification:** no code was executed for this document; "today" statements are taken from LIMITATIONS.md and HLD §9 as of 2026-12-22 and are not independently re-tested here. Repository gates were not run as part of writing this design; see the delivery note for what ran.

## G.6 Sources

- `docs/ideal-state/VISION.md` (v0.1, 2026-12-22) - the 21 points, six invariants, template.
- `docs/agentid-from-first-principles.md` (2026-12-22) - root cause, positioning, founder decision §10.
- `docs/authority-broker/MANIFESTO.md`, `docs/authority-broker/CATEGORY.md` (2026-12-22) - category, must-haves, anti-patterns, moat, open questions.
- `docs/architecture/ideal-state-design.md` (2026-12-12, audit pass 2026-12-13) - the existing HLD; decisions D1-D12.
- `docs/LIMITATIONS.md` (kept current) and `README.md` - the today ledger.
- agent-identity: `docs/reference/standards-matrix.md`, `docs/security/threat-model.md`, `intent-work/agentid-founder-qa/transcript.md` - standards mapping, threats, founder intent (Rounds 15-18, 30-32, 38-39 especially).
- `intent-work/design-agent/INVARIANTS.md`, `intent-work/agentid-page-revamp/DESIGN-PRACTICES.md` - the design-agent's contract.
