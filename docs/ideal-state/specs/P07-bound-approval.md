<!-- Normative spec P7. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P7. Approval is bound, single-use and contextual

**Impact:** supporting (load-bearing for I4). **Invariants touched:** I4, I2.

## P7.1 Scope and conformance target

This point governs the approval artifact and its binding contract: request contents, decision signature, single-use consumption, expiry, role and dual control, context integrity, and rejection recording. It does not govern who the approver is at the identity layer (P5) or the atomic consumption store (P12).

Conformers: the **approval service/workflow**, **channel adapters** (Slack, ticket, IdP), and the **gate** (consumption).

## P7.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P7-R01 | MUST | An ApprovalRequest MUST carry envelope digest, mandate head, chain head, effect summary, amount, resource, reason code, approver role, threshold hit, nonce, `created_at` and `expires_at`. | I4 | T-P7-R01 | §C P7 §3 |
| P7-R02 | MUST | An approval MUST authorize only the exact `(envelope_digest, mandate_head)` pair; a mismatch on either MUST deny. | I4 | T-P7-R02 | §C P7 §4 |
| P7-R03 | MUST | Approval consumption MUST be atomic and single-use: at most one execution per approval, enforced in the durable store. | I4 | T-P7-R03 | §C P7 §4 |
| P7-R04 | MUST | An expired approval MUST deny, including expiry crossed during handling; a new request is then required. | I4 | T-P7-R04 | §C P7 §4 |
| P7-R05 | MUST | The approver MUST hold the role the mandate requires for that effect/amount, checked against the pinned registry. | I4 | T-P7-R05 | §C P7 §4 |
| P7-R06 | MUST | Above configured thresholds, two distinct approvers with distinct keys MUST approve (dual control). | I4 | T-P7-R06 | §C P7 §4 |
| P7-R07 | MUST | Displayed facts MUST be derived from the envelope. Agent-supplied reason text MUST be labeled untrusted and sanitized, and MUST NOT be authoritative for any displayed fact. | I4 | T-P7-R07 | §C P7 §4 |
| P7-R08 | MUST | A rejection MUST be recorded with a receipt, not silently dropped. | I6 | T-P7-R08 | §C P7 §4 |
| P7-R09 | MUST | The approval decision MUST be signed by the approver's key; a decision signed by the agent's key MUST be rejected. | I4 | T-P7-R09 | §C P7 §3 |
| P7-R10 | SHOULD | The system SHOULD keep at most one open request per action class per approver and expose a paging-rate metric, so request flooding cannot manufacture fatigue. | I4 | T-P7-R10 | §C P7 §5 |

## P7.3 Data model

```text
ApprovalRequest
  id | envelope_digest | mandate_head | chain_head
  action | system | resource | amount AttributeValue
  reason_code | reason_text (UNTRUSTED, labeled) | approver_role | threshold_hit
  nonce | created_at | expires_at

ApprovalDecision
  request_id | envelope_digest | mandate_head
  approver ApproverRef | decision approve|reject | channel_ref
  signed_at | expires_at | signature | key_ref
```

## P7.4 State machines

Approval: `requested → approved | rejected | expired`; `approved → consumed` (atomic, terminal) or `approved → expired` if not consumed in time. `consumed` is terminal and cannot authorize a second execution. A `rejected` request can never become `approved`; a new request is needed. Unknown/unreadable state denies.

## P7.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `AP-E001` | digest or mandate-head mismatch | deny |
| `AP-E002` | already consumed | deny |
| `AP-E003` | expired | deny |
| `AP-E004` | approver lacks role | deny |
| `AP-E005` | dual control unsatisfied | deny (pending second approval) |
| `AP-E006` | agent-key-signed decision | deny |
| `AP-E007` | approval service down | threshold actions deny; in-mandate routine unaffected |
| `AP-E008` | approver key revoked | deny |

No error maps to allow.

## P7.6 Security considerations

Mitigated: forged chat approval, prompt injection in the approval context, approver phishing (signed decisions), key theft (registry + status), nonce leakage (nonce in request, not sufficient alone), rubber-stamping (metric + mandate tightening rule: if humans rubber-stamp, the mandate gets tightened, not the humans).

Not mitigated: a compromised channel adapter can misdeliver but cannot forge a signed decision; a compromised approver key is bounded by dual control and status; an approver who is coerced is out of scope (recorded).

## P7.7 Privacy considerations

Approval context contains action details; the receipt records the approval digest and approver reference, not full context. Reason text is untrusted free text: it MUST be bounded in length, sanitized, and excluded from any display that could be mistaken for authoritative facts. Approver references are pseudonymous.

## P7.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | A full request carries all fields. | A request missing mandate head is rejected. | A request whose amount is a string `"50000"` is rejected (typed value, P3). |
| R02 | Exact pair approves once. | Replaying the approval on a different action fails; an older mandate version fails. | Same envelope, same digest, different mandate head fails. |
| R03 | N=2 parallel executions with one approval: exactly one proceeds. | N=2 both proceed in a wrong implementation; caught. | Crash after consume, before execution: no second execution; outcome `not_executed` or `unknown` (P12). |
| R04 | Unexpired approval consumes. | Expired approval denies. | Expiry crossed while the approver is deciding: deny + new request. |
| R05 | Role-holder approves. | Wrong-role approver denied. | Registry swapped without mandate change: deny (P1-R11). |
| R06 | Two distinct approvers approve. | One approver signing twice with two keys fails (same subject); one key reused fails. | The agent's key cannot be one of the two. |
| R07 | Displayed amount/resource come from the envelope. | A display that shows the agent's reason text as the amount fails. | Injection text in the reason field is rendered labeled/literal, never interpreted. |
| R08 | Rejection mints a receipt. | A silent-drop implementation fails. | Rejection receipt is chain-verified like an allow. |
| R09 | Approver-key signature verifies. | Agent-key signature rejected. | An approval signed by the approver but with a `kid` label claiming the agent is rejected by key material, not label. |
| R10 | Second open request for the same class is collapsed or paged once. | Request flood produces N pages in a wrong implementation; caught by the metric. | Paging rate above threshold raises an alert. |

## P7.9 Conformance profile

`agentid-conformance/P7/v1-core`: P7-R01..R09. `v1-full`: adds R10. A deployment may claim "bound approval" only with R02/R03/R09 passing; otherwise the only permitted wording is "approval recorded".

## P7.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P7-R01 | `partial` | Requests carry a subset today; the full field set (envelope digest, chain head, typed amount) is not complete (LIMITATIONS: `approval_request_id` transient + reserved, not retained; generated approval lacks `approval_id` etc.). |
| P7-R02 | `partial` | Approvals bind delegation/action in the shipped workflow, but `envelope_digest` in the receipt is a known gap (LIMITATIONS: `envelope_digest` recompute is a hard blocker; approval binds delegation id and action, not the canonical envelope digest). |
| P7-R03 | `partial` | `Ledger.ConsumeApproval` is atomic in-memory; optional durable replay markers exist (SQLite `approvals.db`, `O_EXCL` file marker); **not exactly-once**, not crash-absolute (LIMITATIONS F2). |
| P7-R04 | `partial` | Approval expiry is checked fail-closed (reviewer fix: allow paths flipped to BLOCKED under fail-closed expiry checks, demo regenerated); the full "expiry crossed during handling" semantics is not evidenced. |
| P7-R05 | `partial` | `RequireTrustedApprover` + `TrustedApproverKeys` are opt-in, production MCP only (LIMITATIONS S2-06/S2-07). |
| P7-R06 | `target` | Dual control as an enforced gate is not recorded as shipped (mandate widening dual-sign exists separately). |
| P7-R07 | `partial` | Approval context is partly envelope-derived; agent text labeling is not recorded as complete. |
| P7-R08 | `partial` | Reject is supported in the workflow (`Reject` in LIMITATIONS S2-22 partial); a rejection receipt is not recorded. |
| P7-R09 | `partial` | The review endpoint requires `approval_reviewer_key` signer for approve (LIMITATIONS "Approval channel transport" - 503 without); whether the decision object itself carries the approver signature is partial (approval authenticity separate, F4/F5/F13). |
| P7-R10 | `target` | One-open-request and paging-rate metric are HLD metrics without numbers (point file §10). |

## P7.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Which channel is the reference transport (Slack shipped, ticket/IdP target)? | Approvals | First non-Slack deployment. |
| 2 | How is dual control displayed without becoming an approval UI (conflict C3)? | Product/approvals | UX review against the artifact-surface decision (A3). |
| 3 | Is approval delegation (an approver handing off) in scope, and how is it signed? | Product | Threat-model review. |
| 4 | What is the paging-rate alert threshold? | Operator | Pilot data. |

---
