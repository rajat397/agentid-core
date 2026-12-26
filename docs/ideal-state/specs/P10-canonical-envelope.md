<!-- Normative spec P10. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P10. The envelope is canonical and the executed action is the decided action

**Rev 2026-12-22:** R02 is the single normative reserved-key list (P5 and P8 cross-reference it); R08 cites P7-R02 as the canonical approval-binding rule (adversarial review findings 19, 21).

**Rev 2026-12-22 (round 3):** the reserved-key list adds `provenance` and `tool_manifest_digest` and is now derived from the Envelope schema plus the non-envelope authority fields, so it cannot drift (pass-3 P2-8).

**Rev 2026-12-26 (P10-A):** implemented the canonical envelope model (operator fields actor/delegation/provenance/tool digests/policy digest on the Envelope, structural-key handling, deep-copy immutability), Unicode/exponent canonicalization rules, executing-stage digest re-verification (EN-E004) with envelope-derived payloads, wire-schema pinning in the proxy (EN-E003), unified reserved-key scan with EN-E002/EN-E005 tagging, envelope parse round-trip, and verifier recompute from retained receipt fields (R11). Legacy unstamped envelopes keep their pre-P10 digests (new fields omitted when empty); frozen decision vectors unchanged.

**Impact:** core. **Invariants touched:** I1, I4, I6.

## P10.1 Scope and conformance target

This point governs the envelope: canonicalization, digest, reserved-key dominance, schema pinning, and the identity between the decided action and the executed action. It does not govern the verdict logic (P11) or the receipt format (P13).

Conformers: the **gate** (envelope construction), the **executor/broker** (payload derivation), the **approval service** (binding), and the **verifier** (digest recomputation).

## P10.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P10-R01 | MUST | Envelope serialization MUST be deterministic and typed, producing a stable digest: duplicate keys rejected, numbers typed, Unicode normalized per the canonical form, map order irrelevant. | I6 | T-P10-R01 | §D P10 §2 |
| P10-R02 | MUST | Operator-owned fields MUST override anything agent-supplied; reserved authority keys in agent input MUST be stripped and flagged in the receipt. This requirement owns the single normative reserved-key list (§P10.3); P5-R02 and P8-R08 cross-reference it. | I4 | T-P10-R02 | §D P10 §3 |
| P10-R03 | MUST | The tool identity and the tool schema/manifest digests MUST be pinned in the envelope. | I1 | T-P10-R03 | §D P10 §2 |
| P10-R04 | MUST | There MUST be no TOCTOU: the executor receives the same immutable envelope object that was decided on, and the downstream request MUST be derived from that envelope by broker code, never re-encoded from agent input. | I1 | T-P10-R04 | §D P10 §2 |
| P10-R05 | MUST | The digest MUST depend only on canonical content; no timestamp, nonce-generated randomness, or ambient state may enter the digested body beyond fields the envelope defines. | I6 | T-P10-R05 | §D P10 §4 |
| P10-R06 | MUST | A mutation of the envelope between decision and execution MUST abort with `not_executed` (digest mismatch), never execute. | I1 | T-P10-R06 | §D P10 §4 |
| P10-R07 | MUST | A tool schema or manifest change between decision and execution MUST block execution. | I1 | T-P10-R07 | §D P10 §4 |
| P10-R08 | MUST | An approval MUST bind the same envelope digest the decision uses (canonical binding rule P7-R02). | I4 | T-P10-R08 | §D P10 §4 |
| P10-R09 | MUST | Canonicalization MUST be idempotent: `canonicalize(parse(canonicalize(e))) == canonicalize(e)` for every valid envelope. | I6 | T-P10-R09 | §D P10 §4 |
| P10-R10 | MUST | Two envelopes differing only in attribute type (`500` vs `"500"`) MUST have different digests. | I6 | T-P10-R10 | §D P10 §7 |
| P10-R11 | SHOULD | The original envelope SHOULD be retained (privacy-reviewed) so the receipt's `envelope_digest` can be recomputed rather than merely length-checked. | I6 | T-P10-R11 | §D P10 §8 |

## P10.3 Data model

```text
Envelope
  action string REQUIRED | system string REQUIRED | resource {type, id} REQUIRED
  attributes map<string, AttributeValue> REQUIRED  // typed (P3)
  actor AgentRef REQUIRED        // from session (P5), never payload
  delegation_id string REQUIRED | nonce string REQUIRED | stage string REQUIRED
  provenance []string REQUIRED
  tool_schema_digest digest REQUIRED | tool_manifest_digest digest REQUIRED
  policy_digest digest REQUIRED
  digest digest REQUIRED         // SHA-256 over canonical form excluding digest

Agent arguments live under `args`. Reserved keys stripped from agent input
(the single normative list, owned by P10-R02; P5 and P8 cross-reference it):
system, action, resource, delegation_id, actor, principal, approver, caps,
stage, nonce, policy_digest, tool_schema_digest, tool_manifest_digest, provenance.
```

The reserved-key list is derived, not hand-maintained: it is every Envelope field the gate sets from the session or operator configuration (all fields above except `attributes`, which is agent input, and the computed `digest`) plus `principal`, `approver` and `caps`, which are authority fields that are never agent input. Adding a field to the Envelope schema adds it to this list in the same change; there is no second list (P5 §3, P8-R08).

## P10.4 State machines

Envelope at the gate: `constructed` (from session + operator mapping + agent args) `→ decided` (verdict recorded) `→ [approval_pending → approved] → executing` (digest re-checked) `→ executed | not_executed | unknown`. Any digest mismatch at `executing` moves to `not_executed`. There is no transition from `not_executed` to `executed`; a retry is a new request.

## P10.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `EN-E001` | duplicate key / NaN / unicode ambiguity at parse | deny |
| `EN-E002` | agent-supplied reserved key | ignore + flag |
| `EN-E003` | schema/manifest drift | block; `not_executed` |
| `EN-E004` | envelope mutated after decision | abort; `not_executed` |
| `EN-E005` | digest mismatch between approval and decision | deny |
| `EN-E006` | nonce replay | consumed (P12); deny |

No error maps to allow.

## P10.6 Security considerations

Mitigated: TOCTOU, parameter smuggling, canonicalization collisions, authority-field injection, schema confusion, approval/execution mismatch. Not mitigated: a compromised broker process that mutates the envelope in memory (P19); a downstream that ignores what it is sent (outside boundary); the agent reading its own args (not a secret).

## P10.7 Privacy considerations

Attributes may hold sensitive arguments (personal data, amounts). Receipts MUST carry the digest plus references and redacted summaries, never raw payloads. Retaining the original envelope (R11) MUST be privacy-reviewed: encrypted at rest, retained per P15, or stored as refs plus digest when the payload is sensitive.

## P10.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Golden canonical forms for each type. | Key-reordered input with different bytes canonicalizes to the same digest; a canonicalizer that preserves order fails. | Duplicate keys and lone surrogates are rejected, not normalized away. |
| R02 | Reserved key ignored and flagged. | An agent-supplied `system` changes the executed system in a wrong implementation; caught. | Reserved key nested inside `args` is not stripped (it is a normal arg) but is never interpreted as authority. |
| R03 | Schema digest pinned. | A tool whose schema changed after the mandate compiled is blocked. | Manifest digest mismatch also blocks. |
| R04 | Executed payload fields equal envelope-derived fields. | Re-encoding agent input at execution is caught by a field-equality test. | A downstream payload with one extra agent-controlled field fails. |
| R05 | Digest stable across runs. | A digest including a timestamp changes between runs; caught. | Digest of the same envelope with different map order is equal. |
| R06 | Mutation harness flips one byte in the execution copy ⇒ abort. | An executor that re-reads agent input instead of the decided envelope executes the mutated action; caught. | Mutation after the digest check but before the socket write is prevented by passing the immutable object. |
| R07 | Schema change between decide and execute blocks. | An executor that ignores the schema digest executes; caught. | Manifest change only (same schema) also blocks. |
| R08 | Approval digest equals decision digest. | Approval for a different envelope digest denies. | Same digest, different mandate head denies (P7-R02). |
| R09 | Property test over random envelopes. | A canonicalizer that is not idempotent on floats fails. | Exponent forms (`1e3` vs `1000`) converge only if the type is the same; otherwise they differ. |
| R10 | Typed difference produces different digests. | A canonicalizer coercing types produces equal digests; caught. | `true` vs `"true"` also differ. |
| R11 | Retained envelope recomputes the receipt digest. | A length-only check passes a tampered digest; caught by recompute. | Retention artifact with raw sensitive payload fails the privacy review gate. |

## P10.9 Conformance profile

`agentid-conformance/P10/v1-core`: P10-R01..R10. `v1-full`: adds R11. Claiming "bound to what ran" requires R04/R06/R08 passing; otherwise the wording is "envelope recorded".

## P10.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P10-R01 | `shipped` | Deterministic typed canonicalization: duplicate keys rejected (existing), lone surrogates/invalid UTF-8 rejected at parse (EN-E001), combining marks rejected (precomposed form required), exponent integral forms converge (1e3 == 1000), map order irrelevant (goldens). |
| P10-R02 | `shipped` | Single derived reserved-key list (authority fields + structural envelope keys); operator mapping overwrites agent values; attempts flagged `reserved_key_ignored` with `spec_code: EN-E002` on every outcome — the Validate-side scan flags only caller-supplied mismatches (gate-stamped operator fields are not false-flagged; direct library callers rely on the same comparison set: identity keys always, actor/delegation/policy by mismatch). Nested `args` keys remain normal args, never authority (structural handling in BuildEnvelope). |
| P10-R03 | `shipped` | Tool schema/manifest digests pinned into every gate envelope (absent schema pins to the empty-schema digest, so later appearance is drift). Wire-schema pin enforced in the proxy against the compiled pin. |
| P10-R04 | `partial` | Gate HTTP and connector paths derive executed payloads from the decided envelope snapshot (deep-copied at construction; flat reconstruction de-synthesizes money). Remaining: direct `Act` library callers still execute from their own maps (decision-only API), and wrap-mode child-forward execution occurs in the child from the forwarded line. |
| P10-R05 | `shipped` | Envelope digest depends only on canonical envelope content (omitempty operator fields; no timestamps/randomness). Receipt body hash still includes issued_at by evidence design (separate from envelope digest). |
| P10-R06 | `shipped` | Executing-stage re-digest (`verifyExecutingEnvelope`, EN-E004) runs before approval consumption and before any downstream effect on gate paths (HTTP executor, connector, child-forward return); falsified at unit level. Direct `Act` library callers execute from their own maps (decision-only API) and wrap-mode child-forward execution occurs in the child from the forwarded line — both outside gate derivation, hence R04 `partial`; shadow-denied forwarding executes the original line by trial design. |
| P10-R07 | `shipped` | Schema/manifest drift blocks with `not_executed` (approval-bound and wire-pin paths, EN-E003); falsified for schema-only, manifest-only, and wire drift. |
| P10-R08 | `shipped` | Approval binds the same recomputed envelope digest + mandate head (P7 rules); digest mismatches deny EN-E005. Legacy amount-only fallback exists only behind explicit `AllowLegacyAmountApproval` (P7-A). |
| P10-R09 | `shipped` | `ParseEnvelope(ToMap)` round-trip is canonicalization-idempotent (property falsifier over generated envelopes incl. money/sets/bools); legacy unstamped envelopes digest identically to pre-P10. |
| P10-R10 | `shipped` | Typed pairs falsified (`500` vs `"500"` on plain attributes differ; money forms converge by P3 synthesis design). |
| P10-R11 | `shipped` | Receipts retain envelope fields (attributes + operator fields, refs only when supplied); the external verifier recomputes the envelope digest from retained fields instead of length-checking (tamper falsifier). Retention is the existing receipt store (no new sensitive payload storage). |

## P10.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Which canonical form is the contract (JCS vs a custom typed form), and does changing it fork verification (one-way door like D6)? | Evidence/formats | Format v2 design review. |
| 2 | How is the original envelope retained for recompute without storing sensitive raw payloads (refs + digest vs encrypted body)? | Evidence | Privacy review. |
| 3 | How is the tool schema pinned across MCP protocol-version negotiation? | MCP adapter | MCP version matrix test. |

---
