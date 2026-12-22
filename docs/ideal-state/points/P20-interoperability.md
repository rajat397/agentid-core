<!-- Ideal-state point P20. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P20. Interoperability is the point

**Impact:** supporting. **Invariants touched:** I6.

### 1. Context and root
A trust product that only its vendor can verify is a log. A format only one implementation can read is a lock-in. Root: the receipt, the mandate, and the verifier must be open, versioned, and testable by others, and the standards we cite must be mapped including the gaps.
Today [S]/[P]: Go-only (no second-language verifier); the agent-identity repo reports verifier slices for OIDC ID tokens, RFC 8693, SPIFFE IDs, SCIM lifecycle and NGAC-style graphs; a standards matrix exists with statuses including "not shipped"; MCP, OAuth/OIDC verifier slices, SPIFFE and SCIM are partial with the IdP/issuer stack not shipped.

### 2. Target behavior
- OAuth 2.1 and RFC 8693, SPIFFE-style identity, MCP, OIDC, SCIM where applicable.
- An open receipt and mandate format with conformance vectors.
- A NIST mapping that includes gaps (the standards matrix is the model).
- The verifier is the reference, not a proprietary console.

### 3. Interfaces and data model
Formats: `agentid-receipt/v1`, `agentid-mandate/v1`, `agentid-pack/v1` (exists as a name), `evidence-bundle/v1`. Conformance vectors: JSON fixtures + expected CheckReport + verifier CLI invocation. Standards mapping document with status values (implemented/partial/planned/design target/deferred/open).

### 4. Invariants
- **J1** Formats are versioned and open (Apache-2.0 verifier).
- **J2** Vectors are language-neutral test data, not a second implementation.
- **J3** The NIST mapping includes a "where we are behind" section (the standards matrix already does).
- **J4** No hosted dependency for verification.
- **J5** A conformance claim names its vectors and their results.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Format drift | Versioned schemas; old versions still verify |
| Implementation divergence | Vectors are the arbiter |
| Console creep | Verifier-first rule: any feature must be possible offline first |
| Overclaiming standards | Matrix status is the gate; "partially implemented" is the maximum many rows may claim |

### 6. Security and privacy
Threats: verifying the wrong artifact, trusting a bundle's self-declared keys (P14 V5), proprietary verification becoming a trust bottleneck. Answers: pinned vectors, explicit statuses, open verifier. Privacy: vectors contain synthetic data only.

### 7. Acceptance tests
Positive: every published vector passes in the reference verifier with the documented exit code.
**Negative controls:** a known-bad vector (tampered signature, wrong digest) fails; a verifier claiming to check a field it does not must fail its own report test; no claim of a second-language implementation.

### 8. Rollout slices
S1: publish the receipt/mandate/bundle schemas + vectors. S2: conformance CLI (`agentid conformance run VECTORS`). S3: NIST mapping refresh with gaps. S4: OAuth server-stack evaluation (target, not V1).

### 9. Today vs target
Today [S]/[P]: Go-only; verifier slices in the agent-identity repo; standards matrix with honest statuses; no OAuth issuer, no SPIRE stack, no second language.

### 10. Open questions
- Do we publish a conformance badge/checklist (CATEGORY §3 names it as a moat mechanism)?
- Which OAuth pieces are worth shipping vs left to the customer's IdP?
- NGAC usage remains cited-not-verified while ANSI/INCITS 499-2013 is paywalled (agent-identity V8) - does this design rely on NGAC at all? (It does not; noted.)

---
