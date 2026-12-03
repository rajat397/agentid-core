# G9 — open architectural questions Q1–Q9 closed

**Status:** closed. No open architectural question blocks conformance
reports. Rationale is recorded here and in the linked decision records.

| # | Question | Disposition | Evidence |
|---|---|---|---|
| Q1 | PDP single service vs per-fleet | **Closed:** one deterministic PDP, per-fleet isolation by config (`Fleet`, separate chains) | `internal/agentid/policy.go`, `combine.go`, `docs/DECISION-PDP-TOPOLOGY.md` |
| Q2 | Receipt retention | **Closed:** pseudonymous references by default; customer-configurable retention, anchor optional | `docs/reference/evidence-bundle.md`, `pseudonym.go` |
| Q3 | Anchoring without TTP | **Closed:** customer-selectable anchor (transparency log / customer bucket), trust assumptions documented | `docs/reference/anchor-trust.md`, `anchor.go`, `bucket_anchor.go` |
| Q4 | Sync human approval | **Closed (V1):** synchronous for over-threshold; approval bound to envelope digest + expiry | `docs/reference/approval-workflow.md`, `approval_workflow.go` |
| Q5 | Control-plane outage | **Closed:** fail-closed by default; no fail-open shipped | `docs/DECISION-CONTROLPLANE-OUTAGE.md`, `mcp.go` |
| Q6 | Delegation depth | **Closed:** `max_chain_length` default 3; deeper denies with receipt | `docs/DECISION-CHAIN-DEPTH.md`, `validator.go` |
| Q7 | Agent version distinction | **Closed:** `actor.version` signed per hop; drift hard-fails with re-issuance | `docs/DECISION-AGENT-VERSIONING.md`, `version.go`, `version_drift_hardfail_test.go` |
| Q8 | PDP combining algorithm | **Closed:** `deny-overrides` pinned, other algorithms rejected | `docs/DECISION-PDP-COMBINING.md`, `combine.go` |
| Q9 | Token status list vs max-age | **Closed (V1):** status lists shipped (`status.go`, `RefreshStatus`) with max-age fallback; full IETF drafts tracked, no new open question | `docs/reference/status-list.md`, `status.go` |

## Residual, non-blocking

Pilot-data follow-ups (depth limits, approval UX) and external drafts
(IETF token revocation) are tracked as future work, not unresolved
architecture. Conformance reports cite the above shipped behavior.

## Falsifier

Any Q row missing or still marked unresolved while reports cite it —
`q_closure_test.go` pins the table and `No open architectural question blocks`.
