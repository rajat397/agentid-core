<!-- Normative spec P6. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P6. Agent identity is attested, not declared

**Rev 2026-12-22:** R01 is the canonical dev signer/attestor rejection rule (cross-referenced by P8-R04, P17-R06, P19-R01); the SHOULD R06 now has its §8 vector row (adversarial review findings 7, 20, 21).

**Rev 2026-12-25 (P6-A):** implemented: attestations carry a stamped `method` and `verified_at`; the gate verifies every attested hop at decision time (SPIFFE binding, expiry/max-age, trust-domain allowlist, credential digest), production startup refuses dev attestations (`WA-E005`), receipts bind `attestation_digest`, and the wrapper prevents cross-delegation attestation replay (`WA-E004`). SPIRE is the documented production default (optional module).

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
| P6-R01 | `shipped` | `NewMCPWrapper` in production fleet refuses any chain whose attestation `IsDev()` (method `dev` stamped by `DevAttestor`, or legacy dev evidence label) with `WA-E005`, alongside the existing `*DevSigner` rejection. Production also requires a stamped production method (`spire`/`mtls`/`sw-attest`) at decision time; a renamed dev attestation (dev evidence under a production method, or an unknown method) is refused. An unattested production chain still starts but is denied at decision time (`WA-E001`). A fabricated attestation still needs an issuer-signed delegation — the issuer is the trust root (P19). |
| P6-R02 | `shipped` | The validator verifies every attested hop at decision time: SPIFFE ID binds the actor, `valid_until` is enforced, a missing credential digest or actor `verification_key` fails closed (`WA-E001`), and when `max_attestation_age_seconds` is configured a missing/stale `verified_at` is denied (`WA-E002`; negative config is a startup error). Payload attestation input is stripped as a reserved key and never consulted. |
| P6-R03 | `shipped` | `Act` records `actor.attestation_digest` (SHA-256 of the canonical attestation) in the signed receipt; tampering breaks ledger verification (`TestP6ReceiptBindsAttestationDigest`). |
| P6-R04 | `shipped` | `trust_domain_allowlist` is gate-owned configuration (`mcp.json` / `MCPWrapperConfig`); a hop whose attestation trust domain is not listed (or is empty) is denied (`WA-E003`), and production startup refuses attested chains with no allowlist configured. The agent cannot choose the attestor or domain: attestation is issued by the (operator-configured) delegation attestor and verified against gate config. |
| P6-R05 | `shipped` | The wrapper binds each attestation (digest + nonce) to the first delegation that presented it, for every attested hop: validation checks read-only (including intra-chain duplicates), `Act` reserves the batch, commits after the receipt is signed but before it is appended, and releases on any failure before commit — so denied calls and signing failures burn nothing; an append failure after commit burns the binding fail-closed until expiry (no orphan receipt). The same attestation under a different delegation is denied (`WA-E004`), reuse under the same delegation is idempotent, expired bindings are evicted, and attestations are short-lived (`valid_until` + optional max age). With `attestation_bindings_file` configured, committed bindings persist (JSONL, fsynced) across restarts; without it the registry is in-process and the short expiry bounds the window. Direct `Validate` callers supply the same hooks via `AttestationReplay`/`AttestationBind`. |
| P6-R06 | `shipped` | Production attestors: SPIRE via `optional/spire` (library; Workload API X509-SVID, stamps `method=spire` + `verified_at` + cert-serial nonce) and the in-core software attestor (`sw-attest`: `agentid attest issue` signs a statement with a configured attestor key; `compile --attestation-file` embeds it; the gate verifies it against `attestor_keys`). The shipped binaries can therefore obtain a production attestation without custom code; a deployment running only the dev attestor may not claim "attested identity" (§P6.9). mTLS/cloud workload identity adapters are future modules and are not claimed. |

## P6.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Which production attestor is the default (SPIRE optional, mTLS, cloud workload identity)? | Platform | Adoption friction vs identity strength pilot. |
| 2 | Per-session or per-call attestation? (Session binding with short max age is the working assumption.) | Architecture | Latency budget vs risk on long sessions. |
| 3 | Can the harness host provide attestation the agent cannot tamper with? | Architecture | Harness capability survey. |

---
