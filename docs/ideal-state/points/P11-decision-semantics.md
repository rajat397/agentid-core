<!-- Ideal-state point P11. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P11. Decision semantics are explicit and explainable

**Impact:** core. **Invariants touched:** I7.

### 1. Context and root
An implicit allow is a bug with good manners. If the decision function can return "allowed" because no rule matched, the policy surface has a hole the size of everything unmentioned. Root: the decision must be total, deny-by-default, deny-overriding, deterministic, and every verdict must carry a reason a human and a machine can read.
Today [S]/[P]: shipped on routed paths - deny-overrides combining, typed predicates, stage ceilings, provenance, unknown-tool rejection on MCP, mapped-or-deny hooks by default.

### 2. Target behavior
```go
type Verdict struct {
    Decision Decision // Allow | Deny | ApprovalRequired | Indeterminate -> rendered as Deny
    Reason   ReasonCode
    Obligations []Obligation
    Evidence EvidenceRef // policy digest, chain head, predicate results digest
    Explanation string  // human-readable, generated from the evaluated facts
}
```
- Deny overrides allow; stage ceilings; provenance taint; unknown consequential capability ⇒ approval or denial; every verdict has a stable reason code and a human explanation.
- Same inputs, same verdict (pure function over envelope, bundle, status, approvals, replay state).
- Every reason code has a test and is documented; a decision is re-derivable from the receipt's evidence refs.

### 3. Interfaces and data model
`func Decide(env Envelope, bundle MandateBundle, status StatusView, approvals ApprovalView, replay ReplayView, now time.Time) Verdict` - pure except `now` injected. Renderer: `agentid explain <receipt_id>` reconstructs the explanation from the receipt + bundle + recorded predicate results.
Reason-code catalog (illustrative, versioned): `allowed`, `denied_explicit`, `denied_no_matching_permission`, `denied_stage_ceiling`, `denied_provenance`, `denied_expired`, `denied_revoked`, `denied_unknown_tool`, `denied_policy_unavailable`, `denied_indeterminate`, `approval_required`, `approval_expired`, `approval_mismatch`, `replay_rejected`, `budget_exceeded`, `drift_blocked`.

### 4. Invariants
- **X1** Default deny: no permission match ⇒ deny.
- **X2** Deny overrides allow, including over approval-required.
- **X3** Indeterminate ⇒ deny (never allow).
- **X4** Stage ceiling: requested stage ≤ mandate stage ceiling.
- **X5** Every reason code has a test; no unreachable or untested branch.
- **X6** Determinism: same inputs ⇒ same verdict (golden tests, with `now` fixed).
- **X7** Every verdict, allow or deny, is receipted with its reason.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Policy bundle missing/unparseable | Deny with `denied_policy_unavailable`, receipted (MCP path shipped) |
| Unknown tool | Deny `denied_unknown_tool` |
| Malformed predicate/attribute | Deny `denied_indeterminate` |
| Approval needed but absent | `approval_required` (not allow) |
| Shadow verdict | Recorded as a verdict; can never be recorded as `allow` in enforce mode |
| Clock skew | Injected `now` policy; expired-by-clock approvals deny |

### 6. Security and privacy
Threats: implicit allow, allow-after-deny ordering bug, reason-code confusion that lets a client treat `approval_required` as allowed, explanation leaking policy internals to the agent. Answers: single decision function with deny-overrides, exhaustive branch tests, client contract where only `allow` permits execution, and explanations stored in the receipt for humans, not returned verbatim to the agent (the agent gets a coarse reason).

### 7. Acceptance tests
Positive: every branch of the decision function has a test; a recorded decision re-derives to the same verdict from its evidence.
**Negative controls:** an empty mandate denies; a rule that matches nothing denies; a deny plus an allow for the same action denies; an `approval_required` verdict must not result in downstream execution; a shadow verdict must never be persisted as `allow`.

### 8. Rollout slices
S1: reason-code catalog + branch tests. S2: `agentid explain` from receipts. S3: client contract enforcement (only allow executes) across all entrypoints. S4: re-derivation in the offline verifier (P14).

### 9. Today vs target
Today [S]/[P]: deny-overrides documented (`reference/policy-combining.md`), stage ceilings and provenance in the wrapper, unknown-tool deny on MCP, hook mapped-or-deny. Target: complete reason catalog, explain command, re-derivation.

### 10. Open questions
- Is the reason code part of the signed receipt contract (versioned enum) or free text? (Versioned enum is the design's answer; confirm.)
- How much explanation is stored vs recomputed from the bundle? (Computed is smaller but needs the bundle; stored is self-contained.)
- Does the agent see the reason code at all, or only a coarse deny? (Leakage trade-off.)

---
