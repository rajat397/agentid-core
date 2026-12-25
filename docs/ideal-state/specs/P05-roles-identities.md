<!-- Normative spec P5. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P5. Principal, agent and approver are distinct signed roles

**Rev 2026-12-22:** reserved-key list now cross-references P10's single normative list; R02 delegates the stripping rule to P10-R02; R01 relabeled `target` (not in the today ledger) (adversarial review findings 15, 19, 21).

**Rev 2026-12-22 (round 2):** `PrincipalRef` and `ApproverRef` are the canonical definitions (P1/P4/P7 cross-reference them); the duplicate `Approval` type is removed in favor of P7 §3's `ApprovalDecision`; R06 was `partial` (the OIDC subject is not a signed approval field) (re-review N2, N3). **Superseded by P5-A (2026-12-25):** the verified OIDC issuer+subject is signed into the approval body as `approver_assertion` and the subject is the approval `approver` identity.

**Rev 2026-12-22 (round 3):** §3 no longer repeats the reserved-key list; it points at P10 §3 as the single derived list (pass-3 P2-8).

**Rev 2026-12-25 (P5-A):** implementation slice shipped: reserved authority keys are stripped from agent input and flagged in the signed receipt (ID-E001), actor/principal stay chain/session-bound, approvals enforce approver != actor and key distinct from the agent key unconditionally, role-scoped cosign_above rules enforce `approver_role` against the pinned approver registry, and a verified OIDC approver assertion is signed into the approval body.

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
| R02 | Reserved keys are stripped and flagged. | A gate that forwards `principal` from tool args fails. | A nested reserved-looking key inside an ordinary argument stays ordinary argument data and is never interpreted as authority (P10-R02). |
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
| P5-R01 | `shipped` | Three roles are structurally separate: the principal is the mandate chain's `PrincipalRef`/subject, the actor is the leaf delegation actor (compile pins its `verification_key`; attestation mechanics owned by P6), and the approver is a separately signed approval whose identity must differ from the actor and whose key must differ from the agent verification key. Agent input cannot map to principal/approver/actor (reserved-key stripping). Approval endpoints use a credential separate from the MCP client bearer token (`approval_auth_token_env` / `mcp-serve --approval-auth-token-env`), plus OIDC or HMAC. OIDC reviews bind the verified subject as the approver identity; Slack reviews bind the Slack user id; static-token/HMAC reviews are key-identified (shared `approval_reviewer_key`). |
| P5-R02 | `shipped` | Single reserved authority list (`reservedAuthorityKeys` in `envelope.go`, P10 §3 plus gate authority fields). Top-level agent arguments are scanned before action construction; `actionFrom` refuses to copy reserved `allowed_args`; `BuildEnvelope` keeps identity/authority fields out of attributes; the signed receipt records `{type: reserved_key_ignored, code: ID-E001, keys: [...], status: ignored}` on allowed AND denied outcomes (including early MCP denials). `approval_request_id` is a consumed reference and is not flagged. Direct `Act`/`Validate` also flags `principal`, `approver`, `actor`, `delegation_id`, `caps`, `policy_digest`, `resource` in the action map. Nested reserved-looking keys inside an ordinary argument remain ordinary argument data and are never interpreted as authority (P10-R02). |
| P5-R03 | `shipped` | The receipt actor is built from the leaf delegation/session chain, never from payload; reserved `actor` input is stripped and flagged (`TestP5ReservedKeysIgnoredAndFlaggedOnMCPPath`, `TestP5DirectActFlagsPrincipalActorAndKeepsChainPrincipal`). |
| P5-R04 | `shipped` | Unconditionally, an approval fails unless `approver != actor` and the approval signing key differs from the leaf actor's `verification_key` (checked in `checkApproval`/`checkUntrustedApproval` and `checkTrustedApprover`). Compiled `require_approval` rules with `amount_above` carry `approver_role` into the signed `cosign_above` predicate; `checkApproverRole` requires the approver's registry role to equal it (and any claimed `approver_role` to match); `RequireTrustedApprover` is also applied on the `cosign_above` branch. A role-bearing rule without `amount_above` is refused at compile instead of silently dropped. The pinned `approver_registry_source` is read once, digest-verified and strictly validated, supplying id→role and optional `public_key`; `trusted_approver_keys`/`trusted_approver_roles` files override; `require_trusted_approver` is implied when trusted keys exist. For OIDC reviews the verified subject is the approval's `approver` identity. |
| P5-R05 | `shipped` | The principal is the chain's subject; a per-call `principal` assertion is stripped, never changes the chain subject or receipt actor, and is flagged in the receipt (`TestP5DirectActFlagsPrincipalActorAndKeepsChainPrincipal`). |
| P5-R06 | `shipped` | `OIDCVerifier` enforces `iss`, `aud`/`azp`, `exp`, `nbf`, RS256/ES256 only (never `none`/HMAC), pinned JWKS file or https URL with last-good keys, and unknown `kid` denies. The verified OIDC issuer+subject is recorded as `approver_assertion {source: oidc, issuer, subject}` inside the signed approval body (`TestApprovalHTTPOIDCBearer`), so it is covered by the approval signature, and the subject is the approval's `approver` identity used by actor/role checks (`TestP5OIDCSubjectIsApproverIdentity`). `RequireTrustedApprover` applies to `cosign_above` and `cosign_untrusted` acknowledgements too, and the approval-endpoint credential is separate from the MCP client token. |
| P5-R07 | `shipped` | Parent delegation linkage is explicit and signed (`parent_delegation_id` checked by `chainGraphProblems` at validation and issuance); implied acts-for keys (`acts_for`, `on_behalf_of`, `acting_as`, `delegated_by`) are denied with `ID-E006` on the MCP path and in direct `Validate` (`TestP5ImpliedActsForDenied`). No HTTP header or naming convention can assert authority. |

## P5.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Is the approver's identity carried by an OIDC subject, a key, or both? | Approvals | Settled in P5-A: OIDC subject when OIDC is used; Slack user id for Slack reviews; key id for static-token/HMAC reviews. |
| 2 | Can the principal be a non-human org identity (workload), or only a human/org OIDC subject? | Mandate | Mandate schema review. |
| 3 | How is an approver's departure propagated to the approval registry (SCIM)? | Control-plane | SCIM integration design. |

---
