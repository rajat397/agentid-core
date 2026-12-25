<!-- Normative spec P7. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P7. Approval is bound, single-use and contextual

**Rev 2026-12-25 (P7-A):** implemented: envelope-derived request context (mandate/chain head, typed amount, resource, reason code/text sanitization, approver role, threshold, nonce), exact `(envelope_digest, mandate_head)` binding (`AP-E001`), atomic single-use consumption (parallel-tested), expiry at mint and use, role checks where the mandate names a role plus trusted checks on all approval branches; `cosign_above` dual control with two distinct approvers (distinct keys, or distinct authenticated subjects over a shared server key), signed rejection receipts, and duplicate-request collapse with paging metrics.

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
| P7-R01 | `shipped` | Gate-created requests (`RequestFromAction`) carry envelope digest, mandate head, chain head, effect summary, typed amount (envelope AttributeValue), resource, reason code + sanitized text, approver role, threshold hit, nonce (request id), created/expires. Legacy `Request`/`RequestWithSchema` remain for direct callers with sanitized reason. |
| P7-R02 | `shipped` | Approvals bind `(envelope_digest, mandate_head)`: validator recomputes the envelope digest and, when a mandate head is presented by both approval and gate config, requires exact equality (`AP-E001`). |
| P7-R03 | `shipped` | Consumption is atomic under the workflow lock (parallel N=8 test: exactly one success); durable used-id markers prevent cross-restart replay when the durable store is configured. Downstream exactly-once remains P12 scope. |
| P7-R04 | `shipped` | Expiry is structural at mint (request expiry enforced in `Review`) and at use (`checkApprovalExpiry`); expiry crossed during handling denies and requires a new request. |
| P7-R05 | `shipped` | Role checks run where the mandate names a role: compiled `cosign_above` rules (`approver_role` signed into the predicate, enforced in `checkApproverRole`, including each dual artifact). Trusted-key checks (`RequireTrustedApprover`, implied by configured approver keys) run on the `cosign_above`, side-effect and `cosign_untrusted` branches. The side-effect and untrusted branches have no mandate role source (non-amount rules are refused at compile, D-06), so they check trusted keys only. |
| P7-R06 | `shipped` | Compiled `dual: true` rules require two distinct approver subjects approving the same `(envelope_digest, mandate_head, delegation, action, request, nonce, expiry, schema/manifest digests)`: the workflow collects one signed artifact per approver and the validator verifies each (signature, not-agent, role, trusted). Distinct key material is required for key-signed approvals; server-transport approvals (OIDC/Slack subjects sharing the server reviewer key) satisfy distinctness by distinct authenticated subjects instead — dual strength there is two authenticated sessions over one server key, not two keys. One subject signing twice (even with two keys) fails. |
| P7-R07 | `shipped` | Request context (amount/resource/effect) is derived from the envelope at creation; agent-influenced reason text is control-stripped, whitespace-collapsed and length-bounded (256 runes) and is never an authoritative fact. |
| P7-R08 | `shipped` | Rejection mints a signed denial receipt via the gate's `OnReject` hook (chain-verified in test). |
| P7-R09 | `shipped` | Decisions are signed by the approver key (`SignApproval` over the approval body) and agent-key signatures are rejected by canonical key material (`checkApprovalNotAgent`), not by kid label. |
| P7-R10 | `shipped` | One open request per (action class, obligation, delegation, role, dual, mandate head, schema/manifest digests): duplicates return the existing request and are counted (`agentid_approval_requests_total{result="deduplicated"}`); gate paging notifies only on creation. Alert thresholds remain operator policy (no numeric threshold is claimed). |

## P7.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Which channel is the reference transport (Slack shipped, ticket/IdP target)? | Approvals | First non-Slack deployment. (Slack interactive + HTTP review shipped.) |
| 2 | How is dual control displayed without becoming an approval UI (conflict C3)? | Product/approvals | UX review against the artifact-surface decision (A3). Dual enforcement shipped in P7-A; display remains product work. |
| 3 | Is approval delegation (an approver handing off) in scope, and how is it signed? | Product | Threat-model review. |
| 4 | What is the paging-rate alert threshold? | Operator | Pilot data. |

---
