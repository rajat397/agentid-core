<!-- Ideal-state point P13. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P13. The receipt is the decision record

**Impact:** core. **Invariants touched:** I6.

### 1. Context and root
The missing object in agent security is not a log line - it is **the decision**: who allowed what, for this exact action, under which policy, with which approval, provable later. Logs are produced by the actor, mutable, and record the account rather than the authority. Root: the enforcement point must emit a signed, hash-chained record of each decision that binds every input a third party needs to re-check it, and carries references rather than sensitive payloads.
Today [P]: signed hash-chained receipts with ES256 + ML-DSA-65 ship, plus offline bundles; several bound fields are missing or partial (approval fields, `envelope_digest` recompute, downstream reconciliation), per LIMITATIONS S2-03/S2-04.

### 2. Target behavior
- Every verdict, allow **and** deny, produces one receipt.
- The record binds: actor (agent + attestation digest), principal reference, delegation id and chain head, mandate/policy version digest, envelope digest, approval reference and digest, stage, provenance, downstream outcome, and times.
- Dual signatures: ES256 primary + ML-DSA-65, with `pending_pq` as an explicit state that is never plain valid.
- References and digests only; no secrets, no raw sensitive payloads.
- Versioned schema with a compatibility suite; the chain is per fleet, append-only, anchored periodically.

### 3. Interfaces and data model
```go
type Receipt struct {
    ID          string      // "rcp_" + Hash(Body without ID)
    SchemaVersion int
    Body        ReceiptBody
    Signatures  []Signature // EXCLUDED from Body digest
}
type ReceiptBody struct {
    PrevHash string; Seq uint64; FleetID string
    Actor AgentRef; PrincipalRef string
    DelegationID string; ChainHead string
    MandateDigest, PolicyDigest string
    EnvelopeDigest string
    ApprovalRef, ApprovalDigest string
    Stage string; Provenance []string
    Decision string; ReasonCode string
    Outcome Outcome // allowed_pending | succeeded | failed | not_executed | unknown | blocked | pending_pq
    DownstreamStatus, DownstreamRef string
    Executed bool; AgentIDMismatch *bool
    IssuedAt time.Time; CompletedAt *time.Time
}
type AnchorStamp struct { HeadHash string; HeadSeq uint64; TSA string; GenTime time.Time; Response []byte }
```
Outcome rules: `allowed_pending` before downstream; `succeeded` only if `executed`; `unknown` for reconciliation; `pending_pq` while the PQ leg is queued. `succeeded` with `executed=false` is invalid by verifier rule.

### 4. Invariants
- **H1** One receipt per verdict; no verdict without a receipt (except the stated signer-down gap).
- **H2** `ID == "rcp_" + Hash(Body without ID)` and `Body` is canonical.
- **H3** Dual signatures verify, or the verdict is `valid_primary_pq_pending` - never plain `valid`.
- **H4** `prev_hash` links the chain; a gap is detectable.
- **H5** Every bound field is covered by the signature (tampering any bound field fails verification).
- **H6** No secret or raw sensitive payload in the body.
- **H7** Schema versions are explicit; the verifier handles v1 and v2 separately.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Signer down | No signed receipt can be minted - stated gap; target: queue an unsigned decision record and sign on recovery (chain gap evident) |
| Downstream timeout/unknown | `unknown` outcome + reconciliation flag |
| PQ signer down | `pending_pq`; primary valid; never plain valid |
| Sink down | Spool locally (HLD target); alert at bound |
| Spool full | Fail closed consequential (D5); reads may continue without receipts (bounded exception) |
| Append error | Surfaced, not silent; `failed` result recorded only if append succeeds |
| Chain fork | Prevented by single-writer per fleet (P12) |

### 6. Security and privacy
Threats: agent-written receipts (self-attestation), receipt tampering, PII retention, forged approval linkage, PQ downgrade. Answers: receipts are written by the PEP, not the agent; signed chain + anchors; digest-only payloads; `pending_pq` verdict rules; approval fields bound in v2. Privacy: personal data references are pseudonymous; erasure is a tombstone that preserves the chain (P15).

### 7. Acceptance tests
Positive: a receipt verifies offline with both legs; a `pending_pq` receipt verifies as `valid_primary_pq_pending` and never as `valid`; a schema compatibility suite passes for v1 and v2.
**Negative controls:** tampering any bound field (envelope digest, approval digest, mandate digest, outcome, seq) fails verification; a receipt minted by the agent's key is rejected by the verifier's trust policy; `succeeded` with `executed=false` fails; a `pending_pq` receipt declaring no PQ signature must not be plain valid.

### 8. Rollout slices
S1: approval linkage fields in the receipt (schema v2). S2: envelope digest recompute from the retained envelope. S3: downstream result linkage + `unknown` state. S4: agentid mismatch reconciliation. S5: schema compatibility suite + published format.

### 9. Today vs target
Today [S]/[P]: dual-signed chains, offline bundles, PQ async pipeline, result receipts (`succeeded/failed/not_executed`), `blocked`, `allowed_pending`; hard blockers: approval fields, `envelope_digest` recompute, downstream reconciliation, `MaxClockSkew`/time, schema v2, KMS key trust. Exactly-once is not claimable.

### 10. Open questions
- What is the minimal field set that lets a stranger re-derive a verdict without the mandate bundle (P14)? *Owner: evidence/formats.*
- Is the receipt body canonicalized with JCS, and does the envelope canonicalization share it (P10)? *Owner: formats.*
- Receipt size budget: measured 6.1-6.4 KB dual-signed; how much headroom do v2 approval fields need? *Owner: evidence.*
- How is `agentid_mismatch` reconciled with downstream records, and who runs reconciliation? *Owner: evidence.*

---
