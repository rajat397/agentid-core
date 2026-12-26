# agentid standards conformance

**Status:** requirement-to-code conformance report for `agentid-core` + `agentid-enterprise`, not a certification. `agentid` is not a complete AI application, model provider, MCP server runtime, or full IAM system. It does not implement model training, model hosting, vector memory, sandboxing, kill-switch runtime, OAuth/OIDC issuer, or prompt-injection classifier.

## Scope and status vocabulary

- **implemented**: `agentid` code/tests provide the requirement within its scope.
- **partial**: some mechanism exists; host/gateway/operator responsibility remains.
- **absent**: no `agentid` mechanism; not claimed.
- `agentid` only proves consequential calls routed through `agentid` PEP/MCP wrapper. Unwrapped calls are outside scope.
- No FedRAMP, HITRUST, Common Criteria, OWASP certification, NIST conformance, or production certification claimed.

## Primary targets

1. **OWASP AISVS 1.0** published, locked release; latest stable is 1.01. Source `https://github.com/OWASP/AISVS` `1.0/en`; 191 active requirements. Full row-level matrix in `aisvs-1.0-conformance.md`.
2. **MCP Security Discussion #2404** agent identity/delegation; source `https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/2404`.
3. **MCP Security Discussion #2469** authenticated tool use; source `https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/2469`.
4. **NIST Design Tenets for Agent Identity Management Systems**; source `https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems`; ten tenets.

## agentid product invariant

`agentid` gates a consequential call only if the call is routed through its credential-holding PEP/MCP wrapper. It does not make unwrapped calls safe.

Core mechanism:

- signed delegation chain; scoped constraints; attenuation; expiry; deny-overrides; typed predicates.
- action envelope; canonical JSON; schema/envelope checks; tool mapping authority not from agent.
- `ToolMapping.ToolSchema`, `ToolSchemaDigest`, `ToolManifestDigest`.
- approval signed; `envelope_digest`, `tool_schema_digest`, `tool_manifest_digest`, `nonce`, `approves_request_id`, `expires_at`, `approver`.
- W5 schema/manifest drift after approval denied before downstream credential use; signed receipt emitted; offline `VerifyChain`.
- signed hash-chained receipts; ES256 + ML-DSA-65; `Signature`, `Signatures`, `VerifyChain`, `VerifyEvidenceBundle`.
- status lists; revocation; `StatusRevoked`; `RefreshStatus`; SCIM private; stale cache fails closed.
- `agentid-enterprise` anchor, retention, erasure, OTel; not all OTel/MCP metrics parity proven.
- public `agentid-core` verifier; private operator layer.

## MCP #2404 mapping

| Requirement | Status | Evidence |
|---|---|---|
| optional `_meta.auth` delegation proof on `tools/call` | absent | agentid uses own `approval_request_id` and signed `Approval`; does not implement `_meta.auth.type=delegation-proof` wire format. |
| transport-agnostic proof | partial | agentid own CLI/MCP wrapper; no MCP `_meta.auth` standard shape. |
| self-contained full delegation chain | implemented | `Delegation` chain; `SignerKeys`; `VerifyChain`; no external lookups for receipt verification. |
| backward compatible optional | partial | agentid opt-in wrapper; not MCP protocol patch. |
| agent identity distinct from human/service | partial | actor/leaf identity + pinned keys; no DID requirement; agent uniqueness depends on key issuance. |
| delegation attenuation, never widen | implemented | scoped constraints; attenuation; deny-overrides. |
| mid-request revocation checked at verification time | partial | `StatusLookup`; `RefreshStatus`; status revoked; fails closed; no freshness guarantee after agent reasoning. |
| proof binds action + arguments + chain | implemented | `EnvelopeDigest(action)`, `tool_schema_digest`, `tool_manifest_digest`, approval nonce. |
| unique invocation ID shared across call/result/audit | partial | receipt ID + `approves_request_id`; no MCP canonical `invocation_id` wire field. |
| revocation latency target | absent | no numeric SLA. |
| reconstruction vs call-time verification | implemented | signed receipt + offline verification; approval + action receipt separate. |
| PEP controls credential/side-effect path | implemented | credential-holding PEP; no downstream credential use on deny; caller must not give agent raw credentials. |
| policy decision separate from reasoning | implemented | agent cannot override PEP; `MCPWrapper`. |
| task intent/context revision binding | partial | envelope + mandate-like fields + schema digest; no `intent_id`/`context_revision`/`policy_version` full field set. |
| semantic authority (correct action for purpose) | partial | deterministic policy + constraints; no semantic correctness proof. |

## MCP #2469 mapping

| Requirement | Status | Evidence |
|---|---|---|
| tool-level policy metadata in `tools/list` | absent | agentid `tools/list` does not expose policy fields. |
| `min_tier`, `rate_limit`, `require_approval`, `block` fields | partial | approval + policy + `Stage` + budgets; no `min_tier` field. |
| agent manifest in `initialize` | absent | no MCP `agentManifest`. |
| signed agent manifest | partial | signed delegation + keys; not MCP `agentManifest`. |
| trust tiers `unknown`, `signed-known`, `evidenced`, `privileged` | absent | no trust tier enum. |
| decision receipt in tool result | partial | agentid own `_meta.receipt_id`, signed receipt; no `evidence` field. |
| receipt `policy_digest`, `timestamp`, `kid`, `tool`, `decision`, `tier` | partial | policy/profile digest + issued_at + signature kid + action + outcome; no `tier`. |
| verification endpoint `evidence/verify` | partial | public `agentid verify-signed`, `evidence verify`, `VerifyEvidenceBundle`, `verify-anchor`, `agentid serve /receipts/verify`; not MCP `evidence/verify`. |
| offline no central authority | implemented | verifier checks math with published keys. |
| issuer-independent verification | partial | needs key material; no registry required. |
| Ed25519 default | absent | agentid uses ES256 + ML-DSA-65; Ed25519 not default. |
| algorithm-agnostic | partial | `Signature.Alg`, `VerifySignature`, ML-DSA; not arbitrary. |
| backward compatible | partial | agentid opt-in. |
| stdio support | implemented | `agentid wrap`, MCP stdio proxy. |
| no HTTP dependency | implemented | CLI/stdio/offline verify. |
| shadow mode | partial | `OperatorModeShadow`; not MCP standard. |
| approval retry | implemented | `approval_request_id`. |

## NIST ten tenets mapping

| # | Tenet | Status | Evidence |
|---|---|---|---|
| 1 | Distinct Agent Identification | partial | unique key identities (`internal/agentid/keys.go`); `actor`/`spiffe_id` (`internal/agentid/delegation.go`); pinned `issuer.kid`; no workload-env approved-config full binding; no DID requirement. |
| 2 | Agent Linking, Delegation & Attenuation | implemented | chain + scoped constraints + attenuation + signed actor links (`internal/agentid/delegation.go`, `approval_workflow.go`); pseudonymous subjects optional. |
| 3 | Least & Zero Standing Privilege | partial | scoped narrow grants + expiry + no credentials to agent (`internal/agentid/delegation.go`, `policy.go`); no zero-standing-privilege runtime/JIT issuer. |
| 4 | Short-Lived, Dynamic & Revocable Authorization | partial | expiry + `max_token_lifetime` + status lists + `RefreshStatus` + revocation (`internal/agentid/status.go`); agentid does not issue JIT tokens; caller grants need short TTL. |
| 5 | Human-in-the-Loop Triggers | partial | `cosign_above`, `cosign_untrusted`, `ApprovalWorkflow`, signed approvals (`internal/agentid/approval_workflow.go`, `constraints.go`); thresholds caller-defined; no consent-fatigue UX; no universal high-impact classification. |
| 6 | Mandates and Constraints | partial | signed delegation + constraints + approvals + intent layer (`internal/agentid/delegation.go`, `intent.go`); no full mandate schema; no privacy-preserving consumer mandate. |
| 7 | Architectural Separation of Policy from Reasoning | implemented | PEP gate separate from the agent (`internal/agentid/mcp.go`, `policy.go`); agent cannot expand permissions; model cannot override. |
| 8 | Deterministic Access Decisions | implemented | deterministic validator (`internal/agentid/validator.go`, `combine.go`); no model-primary decision. |
| 9 | Continuous Monitoring | partial | OTel evidence + reconciliation (`internal/agentid/otel_evidence.go`, `observability.go`); enterprise `agentid_mismatch_count`; no full anomaly detection/kill-switch. |
| 10 | Immutable Evidence | implemented | append-only hash chain + signatures + evidence bundle + independent ledger (`internal/agentid/ledger.go`, `evidence.go`); no production storage independence by itself. |

## Remaining gaps

- P20 interoperability (see `conformance-p20.md`): receipt vectors are
  published as data with a pinned-digest claim, but no second-language
  verifier implementation exists yet; format naming drift is documented
  in `formats.md` (spec alias vs wire identifiers).

- no MCP wire extensions implemented (`_meta.auth`, `agentManifest`, `evidence`, `evidence/verify`, policy fields).
- no trust tiers.
- no `Ed25519` default; ES256 + ML-DSA-65.
- no MCP `evidence` result field.
- no canonical `invocation_id` across call/result/audit.
- no `intent_id`, `context_revision`, `policy_version` complete set.
- approval single-use replay rejection via `Ledger.ConsumeApproval` (+ optional durable `O_EXCL` marker); optional durable replay marker; `ApprovalWorkflow` requests in-memory, not exactly-once downstream; `nonce` required; **F2 scoped**.
- no AI-augmented review required in addition to deterministic gate.
- no reversibility classification enforcement.
- no per-tool quota/timeout/sandbox/kill-switch.
- no JSON Schema argument validation against declared `ToolSchema`.
- no unknown/oversized parameter rejection beyond `AllowedArgs`.
- no OAuth issuer/token endpoint, discovery/JWKS, DPoP, mTLS, OIDC IdP, login or consent UX in `agentid`; RFC 8693 and OIDC ID-token verifier slices ship.
- no full MCP server transport hardening.
- no CMS chain verification; external `openssl ts -verify`.
- no second-language PQ verifier proven.
- no production certification / paid pilot evidence.

## OWASP AISVS

Full stable AISVS 1.0 row-level matrix in `aisvs-1.0-conformance.md`. Summary:

- **agentid-relevant partial rows:** C5.2.5, C9.2.1, C9.2.2, C9.2.5, C9.2.8, C9.2.9, C9.3.3, C9.3.4, C9.3.5, C9.3.6, C9.4.1, C9.4.2, C9.5.1, C9.5.2, C9.5.3, C9.5.4, C9.5.5, C9.5.6, C9.6.2, C10.1.1, C10.1.2, C10.2.1, C10.2.2, C10.2.3, C10.2.4, C10.2.5, C10.2.7, C10.4.1, C10.4.3, C10.4.4, C10.4.8, C12.1.1, C12.1.2, C12.1.3, C12.4.2.
- **agent-relevant but absent (explicit gaps, corrected 2026-12-02):** C9.3.2 (no output validation), C12.2.1/C12.2.3 (no injection/jailbreak detector), C12.4.3 (no kill-switch/override surface) — previously marked partial, demoted on evidence review.
- **not claimed:** model training, model lifecycle, infrastructure/GPU/edge security, supply-chain AI BOM, model output safety, RAG, vector DB, adversarial robustness, model extraction, general AISVS app requirements.
- **C10.4.8:** partial/strongly relevant; tool-definition snapshot + re-approval before modified tool; W5 denies schema/manifest mismatch; no automatic re-approval request for drift.
