<!-- Ideal-state point P10. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P10. The envelope is canonical and the executed action is the decided action

**Impact:** core. **Invariants touched:** I1, I4, I6.

### 1. Context and root
A decision on a different action than the one that runs is theatre: the agent could get an approval for a benign argument set and execute a harmful one (TOCTOU), or the canonicalization could differ between decide and execute so the digest binds nothing. Root: one canonical, typed representation must be the unit of decision, approval, receipt and execution.
Today [S]/[P]: the wrapper builds the canonical action from operator mapping and agent arguments cannot override authority fields; schema/manifest drift is checked; full `envelope_digest` recompute from a retained original envelope is a hard blocker (LIMITATIONS).

### 2. Target behavior
- Deterministic typed serialization with a stable digest; operator-owned fields override anything agent-supplied.
- Tool and schema version pinned in the envelope.
- No TOCTOU: the executor receives the same immutable envelope object that was decided on; the downstream request is derived from the envelope by broker code, never re-encoded from agent input.
- Reserved authority keys in agent input are ignored and flagged.
- *Alternatives rejected:* (a) hashing the agent's raw JSON - rejected: key order/float/unicode ambiguity; (b) re-parsing agent input at execution - rejected: TOCTOU.

### 3. Interfaces and data model
```go
type Envelope struct {
    Action     string
    System     string
    Resource   Resource   // {Type, ID}
    Attributes map[string]AttributeValue // typed (P3)
    Actor      AgentRef   // from session (P5)
    DelegationID string
    Nonce      string
    Stage      string
    Provenance []string
    ToolSchemaDigest, ToolManifestDigest string
    PolicyDigest string
    Digest     string // SHA-256 over canonical form excluding Digest
}
func Canonicalize(e Envelope) ([]byte, error) // RFC 8785 JCS-style; duplicate keys rejected; numbers typed
func Digest(e Envelope) string
```
Reserved keys stripped from agent input: `system, action, resource, delegation_id, actor, principal, approver, caps, stage, nonce, policy_digest, tool_schema_digest`. Agent arguments live under `args`.

### 4. Invariants
- **E1 Canonical determinism:** canonicalize ∘ parse ∘ canonicalize is idempotent; map order and equivalent encodings converge.
- **E2 Reserved-key dominance:** agent input can never set a reserved field.
- **E3 Digest stability:** the digest depends only on canonical content; no timestamps or random fields inside the digested body.
- **E4 Executed = decided:** the digest recorded for execution equals the digest decided; a mutation between decide and execute aborts with `not_executed`.
- **E5 Schema pin:** a tool schema/manifest change between decision and execution blocks.
- **E6 Approval binding:** the approval binds the same envelope digest (P7 AP1).

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Duplicate JSON keys / NaN / unicode ambiguity | Strict parser rejects ⇒ deny |
| Agent injects authority field | Ignored + flagged in receipt |
| Schema drift after approval | Block, `not_executed` |
| Downstream payload differs from envelope | Broker derives payload only from the envelope; a test asserts field equality |
| Envelope mutated between decide and execute | Digest mismatch ⇒ abort |
| Nonce replay | Consumed (P12) |

### 6. Security and privacy
Threats: TOCTOU, parameter smuggling, canonicalization collisions, authority-field injection, schema-confusion. Answers: immutable envelope, single derivation path, strict canonicalization, pinned schema digests, reserved keys. Privacy: attributes may hold sensitive arguments; receipts carry the digest plus refs, and redacted summaries - never raw payloads.

### 7. Acceptance tests
Positive: golden vectors for canonical forms; property test `digest(parse(canonical(e))) == digest(e)` over random envelopes; the downstream mock receives exactly the fields derived from the envelope.
**Negative controls:** flipping one byte in the execution copy must cause an abort (the test harness mutates the copy); an agent-supplied `system` field must be ignored (the executed system remains the mapped one); a schema change between decide and execute must block; two envelopes differing only in attribute type (`500` vs `"500"`) must have different digests.

### 8. Rollout slices
S1: reserved-key stripping + flagged receipt field. S2: canonicalization + golden vectors + idempotence property test. S3: retain the original envelope (privacy-reviewed) so `envelope_digest` recompute closes the S2-04 blocker. S4: schema pin check between decide and execute. S5: downstream payload derivation equality test.

### 9. Today vs target
Today [S]/[P]: operator mapping wins over agent fields; schema/manifest drift appends `not_executed` and blocks; the receipt's `envelope_digest` presence/length is checked but full recompute is a hard blocker (the original envelope is not retained).

### 10. Open questions
- Which canonical form is the contract (JCS vs a custom typed form), and does changing it fork verification (a one-way door like D6)? *Owner: evidence/formats.*
- How is the original envelope retained for recompute without storing sensitive raw payloads (refs + digest vs encrypted body)? *Owner: evidence.*
- How is the tool schema pinned across MCP protocol-version negotiation? *Owner: MCP adapter.*

---
