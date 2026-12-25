<!-- Ideal-state point P7. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P7. Approval is bound, single-use and contextual

**Impact:** supporting (load-bearing for I4). **Invariants touched:** I4, I2.

### 1. Context and root
Consent to a description is not consent to an action: a chat message "approved: buy $50k ads" is neither bound nor attributable. Root: the approver must consent to the exact action digest, once, with context derived from the action, through a channel that does not share the agent's trust domain.
Today [S]/[P]: a durable file-backed workflow (`approval_dir`), authenticated HTTP review endpoints on `mcp-serve`, Slack paging and interactive buttons (signed callbacks), HMAC ticket callbacks, OIDC operator identity; requests are in-memory unless the durable store is configured; trusted-approver checking is opt-in; approver identity inside the signed approval is implemented by P5-A (`approver_assertion` and the approver identity from OIDC/Slack/key).

### 2. Target behavior
- An ApprovalRequest carries: envelope digest, mandate head, chain head, effect summary, amount, resource, reason, approver role, threshold hit, expiry, nonce.
- Delivery in the approver's existing channel (Slack, ticket, IdP); the decision returns as a signed Approval bound to the digest.
- Single-use consumption; expiry in minutes; dual approval above thresholds; break-glass explicit and dual-controlled; the request context is derived from the envelope, with any agent-supplied text clearly labeled and sanitized.
- *Alternative rejected:* channel-message-as-approval (a Slack "approved" string) - rejected: forgeable and unbound.

### 3. Interfaces and data model
```go
type ApprovalRequest struct {
    ID string; EnvelopeDigest string; MandateHead string; ChainHead string
    Action, System, Resource string; Amount AttributeValue
    ReasonCode string; ReasonText string // agent text: labeled untrusted
    ApproverRole string; ThresholdHit string; Nonce string
    CreatedAt, ExpiresAt time.Time
}
type ApprovalDecision struct { // P5 Approval extended
    RequestID, EnvelopeDigest, MandateHead string
    Approver ApproverRef; Decision Decision // approve | reject
    ChannelRef string // slack ts, ticket id, oidc sub
    SignedAt, ExpiresAt time.Time; Signature Signature
}
```

### 4. Invariants
- **AP1 Binding:** an approval authorizes only the exact `(envelope_digest, mandate_head)` pair.
- **AP2 Single-use:** at most one execution per approval (atomic consumption, P12).
- **AP3 Expiry:** an expired approval denies.
- **AP4 Role:** the approver must hold the role the mandate requires for that effect/amount.
- **AP5 Dual control:** above thresholds, two distinct approvers with distinct keys.
- **AP6 Context integrity:** displayed facts are envelope-derived; agent prose is marked untrusted and never authoritative.
- **AP7 Rejection is recorded** with a receipt, not silently dropped.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Approval service down | Threshold actions deny; in-mandate routine unaffected |
| Channel compromised | Signed approval + nonce + registry binding still required |
| Approval replayed on another action | Digest mismatch ⇒ deny |
| Approval for an older mandate version | Mandate head mismatch ⇒ deny |
| Approver key revoked | Status list rejects |
| Expiry crossed during handling | Deny; a new request is required |
| Agent floods requests (fatigue) | Mandate budgets + paging-rate metrics; one open request per action class |

### 6. Security and privacy
Threats: forged chat approval, prompt injection inside the approval context (the agent writes the reason text), approver phishing, key theft, nonce leakage, rubber-stamping. Answers: digest binding, envelope-derived display, nonce in the request but not the approval decision alone, signed decisions, dual control, paging-rate metrics, and the explicit rule that if humans rubber-stamp, the **mandate** gets tightened, not the humans. Privacy: approval context contains action details; the receipt records the approval digest and approver reference, not full context.

### 7. Acceptance tests
Positive: a full request → channel → signed approval → single execution path.
**Negative controls:** replaying the approval on a different action fails; an expired approval fails; an unauthorized approver fails; one approval cannot authorize two executions (parallel N=2 test); an approval bound to a different mandate head fails; a decision signed by the agent's key fails.

### 8. Rollout slices
S1: durable request persistence (already partial) + single-use in the durable store. S2: envelope-derived context + untrusted-text labeling. S3: approver identity inside the signed approval + registry check. S4: dual control + break-glass review. S5: ticket/IdP transports.

### 9. Today vs target
Today [S]/[P]: see §1. Target: all of AP1-AP7, with the trusted-approver registry production-wired and approver-key revocation.

### 10. Open questions
- Which channel is the reference transport (Slack is shipped, ticket/IdP target)? *Owner: approvals.*
- How is dual control displayed without becoming an approval UI (conflict C3)?
- Is approval delegation (an approver handing off) in scope, and how is it signed? *Owner: product.*
- What is the paging-rate alert threshold (HLD has the metric, no number)? *Owner: operator, from pilot data.*

---

# D. Enforcement (P8-P12)
