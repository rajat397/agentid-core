<!-- Normative spec P6. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P6. Agent identity is attested, not declared

**Rev 2026-12-22:** R01 is the canonical dev signer/attestor rejection rule (cross-referenced by P8-R04, P17-R06, P19-R01); the SHOULD R06 now has its §8 vector row (adversarial review findings 7, 20, 21).

**Impact:** supporting. **Invariants touched:** I3.

## P6.1 Scope and conformance target

This point governs workload attestation at session binding: what counts as attestation evidence, when it is verified, what is bound into the receipt, and what production mode must refuse. It does not govern the principal or approver (P5) or credential issuance (P9).

Conformers: the **gate** (session binding), the **attestor** (SPIRE, mTLS, software attestation, cloud workload identity), and the **receipt** (attestation digest field).

## P6.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P6-R01 | MUST | Production mode MUST reject dev attestors at startup; the process refuses to start (same mechanism class as production rejection of `*DevSigner`). | I3 | T-P6-R01 | §C P6 §4 |
| P6-R02 | MUST | Attestation MUST be verified at decision time or within a declared max age at session binding; it MUST never be trusted from the payload. | I3 | T-P6-R02 | §C P6 §4 |
| P6-R03 | MUST | The attestation evidence digest MUST be in the signed receipt and bound to the session. | I3 | T-P6-R03 | §C P6 §4 |
| P6-R04 | MUST | The trust domain MUST be allowlisted; the agent MUST NOT choose its attestor or trust domain. | I3 | T-P6-R04 | §C P6 §2 |
| P6-R05 | MUST | Attestation replay MUST be prevented by session nonce binding and a short expiry. | I3 | T-P6-R05 | §C P6 §5 |
| P6-R06 | SHOULD | One production attestor SHOULD be the documented default per deployment shape (SPIRE optional, mTLS, cloud workload identity). | I3 | T-P6-R06 | §C P6 §8 |

## P6.3 Data model

```text
Attestation
  method enum REQUIRED  spire | mtls | sw-attest | dev
  trust_domain string REQUIRED
  evidence_digest digest REQUIRED
  verified_at time REQUIRED
  expires_at time REQUIRED (short)

Attestor interface: Verify(context, evidence) -> (Attestation, error)
Gate config: attestor(kind), trust_domain_allowlist, max_attestation_age
```

## P6.4 State machines

Session state: `unbound → attested` (evidence verified within max age) `→ bound` (nonce bound, receipt digest available) `→ active → closed`; `attested` expires to `unbound` after max age and requires re-verification. `dev` attestation is only constructible when the deployment is non-production; in production the process refuses to start (terminal configuration error).

## P6.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `WA-E001` | attestor unavailable | no session; deny |
| `WA-E002` | attestation stale | re-verify; deny if not |
| `WA-E003` | wrong/undeclared trust domain | deny |
| `WA-E004` | replayed attestation (different session) | deny |
| `WA-E005` | dev attestor in production | process refuses to start |

No error maps to allow.

## P6.6 Security considerations

Mitigated: impersonation, attestation replay, downgrade to dev, cross-domain claim. Not mitigated: a compromised attestor (P19 broker security; trust root is external), and a harness host that lies about the workload (P8 G4 deployment property).

## P6.7 Privacy considerations

Attestation evidence is recorded as a digest in the receipt, never raw evidence. Workload identifiers (trust domain, SPIFFE ID) may be pseudonymous deployment identifiers; they MUST NOT contain personal data.

## P6.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Production with a real attestor starts. | Production with dev attestor refuses to start. | A dev attestor renamed to a non-dev kind is still rejected by construction (kind is not a string the caller sets). |
| R02 | Fresh attestation binds a session. | Attestation copied from the payload is ignored. | Stale attestation past max age is re-verified or denied. |
| R03 | Receipt carries the session's attestation digest. | A receipt with a mismatched digest fails verification. | A receipt from another session's attestation fails. |
| R04 | Allowlisted domain accepted. | Undeclared domain rejected. | Agent-supplied trust domain is ignored. |
| R05 | Nonce-bound attestation accepted once. | Replay in a second session fails. | Replay within the same session is idempotent, not a second binding. |
| R06 | The documented default attestor for a deployment shape starts a session. | A deployment with no documented default cannot claim the SHOULD; an undeclared default is rejected. | A shape-specific default that is a dev method in production is refused at startup (R01). |

## P6.9 Conformance profile

`agentid-conformance/P6/v1-core`: P6-R01..R05. `v1-full`: adds R06. A deployment may not claim "attested identity" while running a dev attestor; the only permitted wording there is "development attestor".

## P6.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P6-R01 | `partial` | Production rejects `*DevSigner` (LIMITATIONS F1), so the rejection mechanism ships for signers; dev attestor rejection is not recorded in LIMITATIONS/HLD §9 and remains target. The same label applies to P8-R04, P17-R06 and P19-R01. |
| P6-R02 | `target` | No production attestor is the default (point file §9). |
| P6-R03 | `target` | Attestation digest in receipts is not recorded as shipped. |
| P6-R04 | `target` | The companion agent-identity matrix reports a SPIFFE ID verifier; that source is outside this repo's today ledger, so no today label is claimed. SPIRE attestation is target. |
| P6-R05 | `target` | Replay prevention at attestation level is not recorded. |
| P6-R06 | `target` | Default production attestor is an open question (owner platform). |

## P6.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Which production attestor is the default (SPIRE optional, mTLS, cloud workload identity)? | Platform | Adoption friction vs identity strength pilot. |
| 2 | Per-session or per-call attestation? (Session binding with short max age is the working assumption.) | Architecture | Latency budget vs risk on long sessions. |
| 3 | Can the harness host provide attestation the agent cannot tamper with? | Architecture | Harness capability survey. |

---
