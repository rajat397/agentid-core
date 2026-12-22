<!-- Normative spec P5. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P5. Principal, agent and approver are distinct signed roles

**Rev 2026-12-22:** reserved-key list now cross-references P10's single normative list; R02 delegates the stripping rule to P10-R02; R01 relabeled `target` (not in the today ledger) (adversarial review findings 15, 19, 21).

**Rev 2026-12-22 (round 2):** `PrincipalRef` and `ApproverRef` are the canonical definitions (P1/P4/P7 cross-reference them); the duplicate `Approval` type is removed in favor of P7 §3's `ApprovalDecision`; R06 is `partial` (the OIDC subject is not a signed approval field) (re-review N2, N3).

**Rev 2026-12-22 (round 3):** §3 no longer repeats the reserved-key list; it points at P10 §3 as the single derived list (pass-3 P2-8).

**Impact:** supporting (load-bearing for approval integrity). **Invariants touched:** I3, I4.

## P5.1 Scope and conformance target

This point governs role separation: which identity may assert what, from which evidence, and what the envelope and approval may never carry. It does not govern attestation mechanics (P6) or approval lifecycle (P7).

Conformers: the **gate** (session binding, reserved-key handling), the **approval verifier**, and the **OIDC assertion verifier**.

## P5.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P5-R01 | MUST | Three role identities MUST be distinct with distinct evidence: principal (human/org, OIDC-verifiable reference), agent (workload, attestation-backed), approver (human authorized for an action class). The agent MUST be structurally unable to assert principal or approver identity. | I3 | T-P5-R01 | §C P5 §2 |
| P5-R02 | MUST | No agent-controlled input may map to `principal`, `approver` or `actor`; the attempt MUST be ignored and flagged in the receipt, never honored. The normative reserved-key list and the stripping rule are owned by P10-R02. | I3 | T-P5-R02 | §C P5 §4 |
| P5-R03 | MUST | The actor MUST be taken from the session binding, never from the payload. | I3 | T-P5-R03 | §C P5 §4 |
| P5-R04 | MUST | An approval MUST verify only if the approver holds the required role, `approver != actor`, and the approval key is distinct from the agent key. | I4 | T-P5-R04 | §C P5 §4 |
| P5-R05 | MUST | The principal MUST be a property of the mandate chain, not of a call; a per-call principal assertion MUST NOT change the effective principal. | I2 | T-P5-R05 | §C P5 §4 |
| P5-R06 | MUST | OIDC assertions MUST be validated for `iss`, `aud`, `exp`, `nbf`, and `alg` (never `none`, never HMAC for an RS/ES key); the JWKS source MUST be pinned or allowlisted, and an unknown `kid` MUST deny. | I3 | T-P5-R06 | §C P5 §4 |
| P5-R07 | MUST | "Acts for" MUST be an explicit signed delegation link, never an implied header or naming convention. | I2 | T-P5-R07 | §C P5 §2 |

## P5.3 Data model

```text
PrincipalRef {kind enum(org|human) REQUIRED, issuer string REQUIRED, subject string REQUIRED,
              claims_digest digest OPTIONAL}
              // canonical definition; P1 §3 (`principal`), P2 §3 (`subject`), P4 §3 (kill-switch actors) cross-reference it
AgentRef      {id string, attestation_digest digest, trust_domain string}
ApproverRef   {subject string, role string, assertion_source enum(oidc|key|channel)}
              // canonical definition; P7 §3 uses it as the approval's `approver` field
```

`ApprovalRequest` and `ApprovalDecision` are defined canonically in P7 §3; this point does not redeclare them.

The envelope `actor` is built by the gate from the session. The reserved input keys are the single normative list in P10 §3 (owned by P10-R02, derived from the Envelope schema there); they are not repeated here.

## P5.4 State machines

Approval authority: `role_holder` → `asserted` (OIDC/key verified) → `authorized_for_action` (registry role matches mandate rule) → `consumed` (P7/P12). A failed assertion or role check is terminal for that approval. An approver whose key is revoked moves to `revoked` (status list) and every unconsumed approval by that approver is unusable.

## P5.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `ID-E001` | reserved key supplied by agent | ignore + flag; not an error the agent can exploit |
| `ID-E002` | approver key not in registry / wrong role | deny |
| `ID-E003` | approver == actor | deny |
| `ID-E004` | OIDC invalid (expired, wrong aud, alg confusion, unknown kid) | deny; no fallback to unverified claims |
| `ID-E005` | principal asserted per call | ignored; receipt flags |
| `ID-E006` | implied "acts for" (no delegation link) | deny |

No error maps to allow.

## P5.6 Security considerations

Mitigated: impersonation, confused deputy, header injection, approval forgery through chat, OIDC mix-up, key confusion by `kid` label. The rule that a *signed* approval is not a *trusted* approval until the registry check passes is normative.

Not mitigated: a compromised IdP (P19), a legitimate approver acting maliciously within role (P7 dual control), and social engineering of the approver (mandate tightening is the answer, not human training).

## P5.7 Privacy considerations

Principal/agent references in receipts are pseudonymous by default (issuer+subject, not email). The approver's identity is recorded because accountability requires it; it MUST be a reference, and the receipt stores the approval digest and approver reference, not full context.

## P5.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Valid three-role chain with proper approval proceeds. | An agent-signed "approval" is rejected. | An agent that supplies a principal header is ignored, not obeyed. |
| R02 | Reserved keys are stripped and flagged. | A gate that forwards `principal` from tool args fails. | A nested reserved key inside arguments is also stripped. |
| R03 | Actor equals the session agent. | A payload `actor` changes the actor in a wrong implementation. | Session replay from another agent's session fails attestation (P6). |
| R04 | Registry-listed role-holder approval verifies. | Approver without role; approver == actor; approval key == agent key each rejected. | A key with a valid-looking `kid` but absent from the registry is rejected. |
| R05 | Principal from mandate chain is stable across calls. | A call-time principal override is rejected. | A delegated child still reports the root principal, not the intermediate agent. |
| R06 | Valid RS256/ES256 assertion accepted. | `alg: none` rejected; HMAC with RS public key rejected; wrong audience rejected. | Unknown `kid` with JWKS unreachable denies (last-good keys only). |
| R07 | Explicit delegation link accepted. | Name-based "acts for" header rejected. | A chain with a skipped link fails. |

## P5.9 Conformance profile

`agentid-conformance/P5/v1-core`: P5-R01..R07. Any claim of "trusted approver" additionally requires P5-R04 and P7-R05 and the registry pinning of P1-R11; without them the only permitted wording is "signed approver".

## P5.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P5-R01 | `target` | The companion standards matrix reports role separation, but that source is outside this repo's today ledger (LIMITATIONS/HLD §9), so no today label is claimed. |
| P5-R02 | `target` | Reserved-key stripping is not recorded as shipped. |
| P5-R03 | `partial` | Actor is session-derived in MCP paths; the full reserved-key guarantee is not evidenced. |
| P5-R04 | `partial` | `checkTrustedApprover` is opt-in and production-wired for MCP only; it adds key presence + match + `approver != actor`, but approval-embedded `approver_keys` are not trusted (LIMITATIONS S2-06). |
| P5-R05 | `partial` | Principal in mandate chain exists; per-call override rejection is not specifically recorded. |
| P5-R06 | `partial` | OIDC operator identity on approval endpoints (RS256/ES256, JWKS file or URL, iss/aud/exp/nbf enforced, `none`/HMAC rejected) ships (LIMITATIONS "OIDC operator identity"). Gap named in the same source: the OIDC subject authenticates the HTTP caller and is not a signed approval field, so the approver-assertion extension is target (LIMITATIONS "OIDC operator identity", 2026-12-13). |
| P5-R07 | `partial` | Signed delegation is current mandate authoring (LIMITATIONS "Public value surfaces", 2026-12-09 round 5: authoring fragmented across signed delegation, profile and tool mappings); an explicit prohibition of implied headers is not recorded. |

## P5.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Is the approver's identity carried by an OIDC subject, a key, or both? | Approvals | Needed before the trusted-approver registry is enforced. |
| 2 | Can the principal be a non-human org identity (workload), or only a human/org OIDC subject? | Mandate | Mandate schema review. |
| 3 | How is an approver's departure propagated to the approval registry (SCIM)? | Control-plane | SCIM integration design. |

---
