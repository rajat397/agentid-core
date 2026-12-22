<!-- Ideal-state point P9. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P9. Credentials are brokered just in time

**Impact:** core. **Invariants touched:** I5.

### 1. Context and root
Custody is what makes bypass useless: if the agent never holds the downstream credential, going around the gate buys nothing. Root: the credential must exist only inside the broker, only for the action that was allowed, only for a short time, and must be revocable.
Today [S]/[P]: wrapper-held static secrets on routed paths; an opt-in lease broker (`"broker": true`) issues per-call scoped leases (1m TTL) and session-scoped leases (5m, per-action scope checks) resolved through a shipped provider ladder (env/file/command/chain/Vault KVv2/AWS Secrets Manager/GCP Secret Manager); `broker_dir` persists lease metadata, never secrets.

### 2. Target behavior
- The broker holds every downstream credential (vault/KMS references). On allow it either (a) executes the downstream call itself, or (b) issues a short-lived, narrowly scoped lease.
- The agent never sees the secret, in any form, on any path.
- Static-key-only downstreams: the broker holds the key and injects it at call time; the broker's decision is the only scope enforcement, and the design says so instead of pretending the downstream enforces scope.
- Leases are revocable (lease id and system kill), auditable, bound to the envelope or session, and never outlive the mandate's session scope.
- *Alternatives rejected:* (a) handing the agent a scoped token - rejected on static-key downstreams and weaker on all; (b) per-tool credential copies - rejected: sprawl; (c) trusting the downstream to enforce scope - rejected: most cannot.

### 3. Interfaces and data model
```go
type SecretProvider interface { Resolve(ctx Context, name string) (Secret, error) } // env|file|command|vault|aws|gcp|chain
type CredentialCapability struct { System string; Supports []string /* scoped_token, oauth_exchange, static_key */; MinTTL, MaxTTL time.Duration }
type Lease struct { ID, System string; Scopes []string; TTL time.Duration; Binding Binding /* envelope digest | session id */; IssuedAt time.Time; RevokedAt *time.Time }
type LeaseManager interface {
    Issue(ctx Context, subject AgentRef, action Permission, scopes []string, ttl time.Duration) (Lease, error) // only after Allow
    Revoke(leaseID string) error
    RevokeSystem(system string) error
}
type Executor interface { Execute(ctx Context, env Envelope, lease Lease) (DownstreamResult, error) }
```
The preferred shape is `Executor`: the broker makes the call and the agent never touches the credential or the downstream socket. Lease-injection is the fallback for tools the agent must call directly.

### 4. Invariants
- **Q1** A credential exists only after an allow: no lease is issued, and no downstream connection is made, for a deny.
- **Q2** The agent process never receives the secret (test: inspect env, files, fds; the broker logs redact).
- **Q3** Lease scopes ⊆ the envelope's authorized permission; a lease for action A cannot execute action B.
- **Q4** Lease TTL ≤ min(mandate session scope, downstream max TTL); revocation stops the next call bounded by TTL.
- **Q5** Static-key downstreams never hand the key to the agent.
- **Q6** Every lease issue/revoke is receipted or logged into the evidence plane with the envelope digest.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Provider/vault down | Deny consequential |
| Lease issuance fails after allow | Return `not_executed`; no downstream call |
| Downstream rejects the scoped token | Declared per-system fallback policy; **never silently broaden** to a static key |
| Broker restart | Leases re-resolve via provider; metadata persists if `broker_dir`; secrets never persisted |
| Revocation propagation lag | Bounded by lease TTL; status list for tokens |
| Lease leak | TTL bound + system revocation |
| Downstream only accepts static key | Broker injects; scope enforced by broker only (stated) |

### 6. Security and privacy
Threats: credential exfiltration from the agent, confused deputy (reusing a lease for another action), secret leakage into logs/receipts/argv, memory scraping, provider compromise. Answers: no secret in the agent at all (executor shape), per-action scope checks, redaction, env-only secret sources, KMS/HSM for high-value keys, short TTLs. Privacy: secrets are never written to evidence; receipts carry a lease id/digest.

### 7. Acceptance tests
Positive: a compromised agent cannot exfiltrate the credential it never had (it inspects its environment, files and fds and finds nothing); a lease is issued after an allow and the call succeeds.
**Negative controls:** a denied call issues no lease and opens no downstream connection (assert on the mock downstream's connection count); a lease for action A cannot execute action B; a config with the same static key also present in the agent env must be refused or reported uncovered (ties to P8 NC1); a broker log containing the secret value must fail a redaction test.

### 8. Rollout slices
S1: executor path for one static-key HTTP downstream. S2: lease issue after allow with the durable consumption store. S3: per-action scope checks on session leases. S4: OAuth token-exchange (RFC 8693) leases. S5: sender-constrained leases (DPoP/mTLS) where downstreams support it.

### 9. Today vs target
Today [S]/[P]: see §1. Target: executor-first, leases always revocable, scope-bound, and the agent never touching the downstream.

### 10. Open questions
- Lease granularity per-call vs per-session (HLD open question; default per-call). *Owner: broker.*
- Does the broker act as an OAuth token-exchange endpoint (RFC 8693) or only as a secret holder? *Owner: broker/standards.*
- How is "the downstream actually enforced the scope" verified when it cannot? (Answer today: it cannot; broker-side only.)
- Are leases sender-constrained (DPoP/mTLS) in V1 or later? *Owner: broker.*

---
