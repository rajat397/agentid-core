<!-- Ideal-state point P19. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P19. The broker is the most privileged component

**Impact:** supporting. **Invariants touched:** I3, I5, I6.

### 1. Context and root
The broker holds credentials, signs receipts and enforces policy; compromising it forges authority. Root: the broker must be least-privileged itself, its keys protected, its releases signed, its threats modeled including the ones it trusts (approver, agent, operator), and its failure contained.
Today [S]/[P]: gate-key custody via file, AWS/GCP KMS, or an external signing command; rotation ceremony with dual control; signed releases (v0.4.0: SHA256SUMS cosign signature Verified OK) from a workflow that also emits SBOM/provenance; the three mutants are specified in the agent-identity threat model, and no executed mutant evidence is recorded in agentid-core's limitations ledger.

### 2. Target behavior
- Least privilege for the broker (no broader downstream credential than needed).
- Keys in KMS/HSM where available; no dev signers in production.
- Signed releases and SBOM; reproducible build evidence.
- A threat model covering compromised agent, approver and broker, collusion, replay, downgrade, and prompt injection inside approval context.
- The three mutants pass before any enforcement deployment: M1 credential leakage, M2 audit reconstruction, M3 right to be forgotten.

### 3. Interfaces and data model
`signer_key | signer_kms_provider=awskms|gcpkms | signer_command*` (mutually exclusive); `rotate request|approve|status`; release artifacts (per-platform binaries, SHA256SUMS, cosign bundle, SBOM, provenance); mutant harness (M1/M2/M3) with exit conditions in the threat model.

### 4. Invariants
- **Z1** Production rejects dev signers and dev attestors.
- **Z2** Under KMS/HSM custody no private key enters the process.
- **Z3** Broker compromise blast radius ≤ live leases (minutes), and evidence remains verifiable offline against published keys.
- **Z4** Releases are signed and the SBOM is published.
- **Z5** Mutants pass before an enforcement deployment, and the mutant suite can fail (positive control).

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Broker compromised | Revoke leases/keys, rotate; past receipts still verify; new authority stops |
| Approver + agent collude | Dual control with distinct keys and roles; still bounded by mandate |
| Key downgrade | Pinned digests, monotonic versions, algorithm fixed per kid |
| Signer down | No signed receipts (stated); queue target |
| Release tampering | cosign verification |

### 6. Security and privacy
Trust boundaries from the threat model: Zone 0 is attacker-controlled by design; the broker is trusted but compromise-contained; approval channels are semi-trusted. Privacy: broker logs redact secrets; evidence holds refs.

### 7. Acceptance tests
Positive: the M1/M2/M3 mutant harness passes on the built system with its documented exit conditions.
**Negative controls:** the same mutants must **fail** on a deliberately vulnerable build (otherwise the mutants prove nothing); production with `DevSigner` refuses to start (existing test); a release without a cosign signature is rejected by the documented install path.

### 8. Rollout slices
S1: mutant harness executable in CI. S2: per-customer key separation option. S3: native PKCS#11 binding (target). S4: reproducible release evidence.

### 9. Today vs target
Today [S]/[P]: KMS custody for AWS/GCP, external command custody, rotation dual control; the mutants are specified in the agent-identity threat model and no executed mutant evidence is recorded in agentid-core's limitations ledger; native HSM is target; no certification claimed.

### 10. Open questions
- Per-customer key separation: shared keys with tenant-scoped signatures vs per-customer keys? *Owner: security/ops.*
- Who operates the root of trust for self-hosted deployments, and how are keys handed over?
- What is the reproducible-build bar we publish?

---
