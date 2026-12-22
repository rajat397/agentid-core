<!-- Ideal-state point P6. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P6. Agent identity is attested, not declared

**Impact:** supporting. **Invariants touched:** I3.

### 1. Context and root
A name in a config file is not an identity; a prompt-injected agent must not be able to claim to be a different agent. Root: the decision point must verify a cryptographic statement about *what workload* is calling, produced by an attestor outside the agent, at decision time.
Today: a dev attestor exists and is explicitly not for production [S]; the optional SPIRE module is a separate cgo module; the agent-identity repo reports a SPIFFE ID verifier shipped [S].

### 2. Target behavior
- Workload attestation (SPIFFE-style, mTLS, or a signed software attestation) is verified when a session is bound; dev attestors are impossible in production (same mechanism class as the existing production rejection of `*DevSigner`).
- The attestation evidence digest is bound into the receipt, so a decision is attributable to a specific attested workload, not a name.
- The attestor's trust domain is allowlisted (no cross-domain impersonation).

### 3. Interfaces and data model
```go
type Attestation struct { Method string /* spire | mtls | sw-attest | dev */; TrustDomain string; EvidenceDigest string; VerifiedAt time.Time; ExpiresAt time.Time }
type Attestor interface { Verify(ctx Context, evidence Evidence) (Attestation, error) }
// Gate config: attestor(kind), trust_domain_allowlist, max_attestation_age.
```

### 4. Invariants
- **WA1** Production mode rejects dev attestors at startup.
- **WA2** Attestation is verified at decision time (or within a declared max age), never trusted from the payload.
- **WA3** `attestation_digest` is in the signed receipt and bound to the session.
- **WA4** The agent cannot choose its attestor or trust domain.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Attestor unavailable | No session; deny (fail closed) |
| Attestation stale | Re-verify; deny if not |
| Wrong trust domain | Deny |
| Attestation replay | Bound to session nonce and short expiry |
| Dev attestor in production | Process refuses to start |

### 6. Security and privacy
Threats: impersonation, attestation replay, downgrade to dev, compromised attestor. Answers: startup rejection, short-lived attestations, allowlisted domains, and receipts that record the digest. Privacy: attestation evidence is a digest in the receipt, not raw evidence.

### 7. Acceptance tests
Positive: a valid attestation verifies, and the receipt carries its digest.
**Negative controls:** production with a dev attestor refuses to start; a receipt whose attestation digest does not match the session fails verification; an undeclared trust domain is rejected; a replayed attestation from another session is rejected.

### 8. Rollout slices
S1: attestor interface + dev attestor rejection in production. S2: mTLS attestation (works with existing deployments). S3: SPIFFE/SPIRE integration via the optional module. S4: cloud workload identity attestor.

### 9. Today vs target
Today [S]/[P]: dev attestor only, explicitly not for production; SPIRE is an optional separate cgo module; no production attestor is the default. Target: one production attestor as default, digest in receipts.

### 10. Open questions
- Which production attestor is the default (SPIRE optional, mTLS, cloud workload identity)? *Owner: platform. Load-bearing: adoption friction vs identity strength.*
- Per-session or per-call attestation? (Session binding with a short max age is the working assumption.)
- Can the harness host provide attestation where the agent cannot tamper with it? *Owner: architecture.*

---
