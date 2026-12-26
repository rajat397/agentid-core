<!-- Normative spec P19. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P19. The broker is the most privileged component

**Rev 2026-12-26 (P19-A):** shipped: alg-per-kid pinning at every verifier (BR-E004: PEM->ES256, raw FIPS-204->ML-DSA-65 enforced inside VerifySignature); wrapped-dev production refusals (BR-E001: RotatingSigner over DevSigners + explicitly-passed DefaultPQSigner); loader BR-E002 refusal when approval reviewer PEM coexists with KMS/command signer custody; executable M1/M2/M3 mutant suite with positive controls (leak scanner catches planted credential + mint refuses it; VF-E007 tamper detection; untombstoned redaction fails); threat-model sections T11-T15 (compromised approver/broker, collusion, downgrade, prompt injection in approval context); release SBOM generated from build info into the signed SHA256SUMS set and published as an asset. Remaining: ExternalSigner closure provenance (uninspectable by construction), approver-PEM exclusivity is loader-only, per-customer keys (R09 SHOULD), binary signing beyond checksum blob.

**Rev 2026-12-22:** R01 cross-references the canonical P6-R01 rule; R06 relabeled `target` (its threat-model source is outside the today ledger) (adversarial review findings 7, 15, 21).

**Rev 2026-12-22 (round 3):** §4 scopes the retired-key overlap to online checks and keeps past receipts verifiable offline against pinned published keys (pass-3 P2-3).

**Impact:** supporting. **Invariants touched:** I3, I5, I6.

## P19.1 Scope and conformance target

This point governs the broker's own security posture: key custody, least privilege, release integrity, the threat model, and the three mutants. It does not govern downstream authorization logic (P8-P12).

Conformers: the **broker/gate**, **release engineering**, **key custody operations**, and the **mutant harness**.

## P19.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P19-R01 | MUST | Production MUST reject dev signers and dev attestors; the canonical rule is P6-R01 (also P8-R04, P17-R06). | I3 | T-P19-R01 | §F P19 §4 |
| P19-R02 | MUST | Under KMS/HSM custody no private key MUST enter the broker process. | I5 | T-P19-R02 | §F P19 §4 |
| P19-R03 | MUST | A broker compromise MUST have a blast radius ≤ live leases (minutes), and past evidence MUST remain verifiable offline against published keys (independent of the online overlap bound, P4-R05). | I3 | T-P19-R03 | §F P19 §4 |
| P19-R04 | MUST | Releases MUST be signed and an SBOM MUST be published. | I6 | T-P19-R04 | §F P19 §4 |
| P19-R05 | MUST | The three mutants (M1 credential leakage, M2 audit reconstruction, M3 right to be forgotten) MUST pass before any enforcement deployment, and the mutant suite MUST be able to fail on a deliberately vulnerable build (positive control). | I6 | T-P19-R05 | §F P19 §7 |
| P19-R06 | MUST | The threat model MUST cover a compromised agent, a compromised approver, a compromised broker, collusion, replay, downgrade, and prompt injection inside the approval context. | I3 | T-P19-R06 | §F P19 §2 |
| P19-R07 | MUST | The signature algorithm MUST be fixed per kid, with pinned digests and monotonic versions; an algorithm change MUST be a new kid, never a reinterpretation. | I3 | T-P19-R07 | §F P19 §5 |
| P19-R08 | MUST | The broker MUST hold no broader downstream credential than the mandate needs (least privilege for itself). | I5 | T-P19-R08 | §F P19 §2 |
| P19-R09 | SHOULD | A per-customer key-separation option SHOULD exist (tenant-scoped signatures or per-customer keys). | I5 | T-P19-R09 | §F P19 §8 |
| P19-R10 | MUST | Broker logs MUST redact secrets and evidence MUST hold references, not payloads. | I5 | T-P19-R10 | §F P19 §6 |

## P19.3 Data model

Config (mutually exclusive signer sources): `signer_key | signer_kms_provider=awskms|gcpkms | signer_command*`. Rotation: `rotate request|approve|status`. Release artifacts: per-platform binaries, SHA256SUMS, cosign bundle, SBOM, provenance. Mutant harness: M1/M2/M3 with exit conditions defined in the threat model.

## P19.4 State machines

Key: `active → retiring` (overlap window) `→ retired`; `retired` keys serve online current-authority checks only inside the overlap (P4-R05). Offline historical verification is not bounded by the overlap: past receipts verify against pinned published keys, including keys retired since (R03, P14-R05). Broker incident: `compromised → contained` (revoke leases, rotate keys) `→ recovered`; past receipts stay verifiable throughout. Release: `built → signed → published`; unsigned artifacts are never `published`.

## P19.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `BR-E001` | dev signer/attestor in production | refuse to start |
| `BR-E002` | private key material in process under KMS/HSM | refuse |
| `BR-E003` | unsigned/tampered release | install path rejects |
| `BR-E004` | kid/alg mismatch | reject signature |
| `BR-E005` | mutant fails | block enforcement deployment |
| `BR-E006` | secret in log | incident; redaction test fails |

No error maps to allow.

## P19.6 Security considerations

Trust boundaries (from the threat model): Zone 0 is attacker-controlled by design; the broker is trusted but compromise-contained; approval channels are semi-trusted. Collusion between approver and agent is bounded by dual control with distinct keys and roles, and still bounded by the mandate. A broker compromise cannot rewrite past evidence that has been anchored and exported, and cannot extend leases beyond TTL.

Not mitigated: root compromise of the customer's host (customer trust root), a compromised IdP, and a supply-chain compromise that defeats cosign verification (reproducible builds are a target).

## P19.7 Privacy considerations

Broker logs redact secrets; evidence holds references. Mutant M3 (right to be forgotten) is the privacy gate: erasure must preserve the chain (P15). Key material never appears in evidence.

## P19.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Production starts with external signer/attestor. | `DevSigner` in production refuses to start (existing test `TestDevKeysFailClosedInProduction`). | A dev key wrapped inside `RotatingSigner` is still rejected. |
| R02 | KMS signer signs; no key in process. | A file key present alongside KMS config fails (mutual exclusion). | Process memory scan finds no private key (test artifact). |
| R03 | After compromise simulation, past receipts verify. | A design where past receipts need the compromised key fails. | New authority stops: leases revoked. |
| R04 | Cosign-verified release installs. | Unsigned release rejected by the documented install path. | A tampered binary with a valid signature for another artifact fails digest check. |
| R05 | Mutants pass on the built system. | The same mutants fail on a deliberately vulnerable build. | A mutant harness that always passes (no positive control) is rejected. |
| R06 | Threat-model sections exist and map to tests. | A missing threat row fails the matrix check. | A threat with no mitigation is marked accepted with reason. |
| R07 | ES256 kid verifies. | Same kid presented with an ML-DSA algorithm is rejected. | Downgrade to a weaker alg under an old kid fails. |
| R08 | Broker's credential scope equals mandate need. | A broader static key held unnecessarily is reported. | A downstream credential for a system not in the mandate is refused. |
| R09 | Per-customer keys verify. | Shared-key tenant can verify another's receipt only if the format allows it - test asserts isolation. | Cross-tenant receipt fails. |
| R10 | Logs redacted. | A secret in a log fails. | Evidence payload scan finds no raw customer content. |

## P19.9 Conformance profile

`agentid-conformance/P19/v1-core`: P19-R01..R08, R10. `v1-full`: adds R09. An enforcement deployment requires R05 (mutants). No certification is claimed or implied by conformance.

## P19.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P19-R01 | `shipped` | Production rejects `*DevSigner` (LIMITATIONS F1) and dev attestors at startup (`WA-E005`, P6-R01 implemented in P6-A). |
| P19-R02 | `partial` | KMS/command custody ships with loader mutual exclusion extended to the approver reviewer PEM (BR-E002 refusal when co-configured with KMS/command custody). Remaining: ExternalSigner closure provenance is uninspectable by construction; no process-memory scan proof. |
| P19-R03 | `partial` | Lease TTL bounds blast radius (1m/5m leases); offline evidence verification ships; a full compromise-containment exercise is not recorded. |
| P19-R04 | `shipped` | v0.4.0 release SHA256SUMS cosign Verified OK; the workflow emits SBOM/provenance (LIMITATIONS v0.4.0 release). |
| P19-R05 | `partial` | Executable M1/M2/M3 mutant tests with positive controls (planted-credential detection, VF-E007 tamper, untombstoned-redaction failure) pass in the standard suite. Remaining: CI gate wiring for a dedicated mutant job and enforcement-deployment blocking policy (BR-E005) are process controls. |
| P19-R06 | `partial` | Threat model now covers compromised approver (T11), compromised broker (T12), collusion (T13), downgrade (T14), prompt injection in approval context (T15) alongside T1-T10, each mapped to implemented controls with residuals stated. |
| P19-R07 | `partial` | Alg pinned per key material inside VerifySignature (PEM->ES256, raw->ML-DSA-65; BR-E004 mismatch rejected on every verifier path using it). Remaining: kid->alg registry with monotonic versions (kid is fingerprint-derived for file signers; command signer kid is operator-declared). |
| P19-R08 | `partial` | Provider ladder and least-privilege design exist; enforcement is not proven. |
| P19-R09 | `target` | Per-customer key separation is an open question. |
| P19-R10 | `partial` | Redaction exists; a full evidence payload scan is not recorded. |

## P19.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Per-customer key separation: shared keys with tenant-scoped signatures vs per-customer keys? | Security/ops | Key-management design review. |
| 2 | Who operates the root of trust for self-hosted deployments, and how are keys handed over? | Security/ops | Deployment runbook. |
| 3 | What is the reproducible-build bar we publish? | Release engineering | Reproducible-build spike. |

---
