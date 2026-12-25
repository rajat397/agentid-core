<!-- Ideal-state point P5. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

**Implementation status:** the 2026-12-22 "Today"/target notes below are the design snapshot; P5-A implementation (including approver identities inside signed approvals) is recorded in `../specs/P05-roles-identities.md` §P5.10 and `../IMPLEMENTATION.md`.

## P5. Principal, agent and approver are distinct signed roles

**Impact:** supporting (load-bearing for approval integrity). **Invariants touched:** I3, I4.

### 1. Context and root
If the agent can speak as its principal, nothing downstream matters: the gate would be validating the agent's claim about who it acts for. Root: three identities exist with different evidence - the principal (a human or org), the agent (a workload), the approver (a human authorized for a class of action) - and the agent must be structurally unable to assert two of them.
Today: subject/actor types are carried in delegations and receipts, OIDC operator identity for approvals shipped, and P5-A now records the approver identity/assertion inside the signed approval (see the implementation status note).

### 2. Target behavior
- Principal identity from an OIDC-verified assertion (human or org), referenced in the mandate, never asserted per call by the agent.
- Agent identity from workload attestation (P6), bound at session creation.
- Approver identity from a human authorization assertion plus a key signature over the approval, checked against the mandate's approver registry (role-scoped). Implemented in P5-A.
- "Acts for" is an explicit delegation link, never an implied header.
- *Alternative rejected:* trusting a `principal` header set by the harness - rejected: header injection is the confused-deputy path.

### 3. Interfaces and data model
```go
type PrincipalRef struct { Subject string; Issuer string; ClaimsDigest string }
type AgentRef     struct { ID string; AttestationDigest string; TrustDomain string }
type ApproverRef  struct { Subject string; Role string; AssertionSource string /* oidc | key | channel */ }
// The envelope's Actor is built by the gate from the session, never from tool input.
// Reserved keys in agent input (principal, approver, actor, system, action, caps) are ignored + flagged.
type Approval struct {
    RequestID string; EnvelopeDigest string; MandateHead string
    Approver ApproverRef; Decision string
    SignedAt, ExpiresAt time.Time; Signature Signature; KeyRef string
}
```

### 4. Invariants
- **ID1** No agent-controlled input maps to `principal`, `approver` or `actor`.
- **ID2** The actor is taken from the session binding, not from the payload.
- **ID3** An approval verifies only if the approver holds the required role **and** `approver != actor` **and** the approval key is distinct from the agent key.
- **ID4** The principal is a property of the mandate chain, not of the call.
- **ID5** OIDC assertions are checked for `iss`, `aud`, `exp`, `nbf`, `alg` (never `none`/HMAC for an RS/ES key), and the JWKS source is pinned or allowlisted.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Agent supplies `principal` in tool args | Ignored, flagged in the receipt; not an error the agent can exploit |
| Agent-signed "approval" | Rejected: key not in the approver registry, actor == approver |
| Approver without the role | Denied with receipt |
| OIDC token expired / wrong audience / alg confusion | Denied; no fallback to unverified claims |
| JWKS fetch fails | Keep last-good keys; unknown kid denies |
| Approver departed / key revoked | Status list rejects the approval |

### 6. Security and privacy
Threats: impersonation, confused deputy, header injection, approval forgery through chat, OIDC mix-up, key confusion by `kid` label. Answers: reserved-key stripping, session-derived actor, registry-scoped approver keys, OIDC strict validation, and the rule that a *signed* approval is not a *trusted* approval until the registry check passes. Privacy: principal/agent references in receipts are pseudonymous by default; the approver's identity is recorded because accountability requires it.

### 7. Acceptance tests
Positive: a valid chain with a properly signed approval by a registry-listed role-holder proceeds.
**Negative controls:** an agent-signed approval is rejected; a self-asserted principal is ignored; an approver without the role is rejected; an OIDC assertion with `alg: none` is rejected; a key with a valid-looking `kid` but not in the registry is rejected.

### 8. Rollout slices
S1: reserved-key stripping + actor-from-session. S2: approver identity inside the signed approval + registry check (production-wired). S3: OIDC for approver assertion (shipped for operator identity; extend to approver). S4: dual-control role model in the mandate.

### 9. Today vs target
Today [S]/[P]: OIDC operator identity on approval endpoints (RS256/ES256, JWKS file or URL); actor/subject types in delegations and receipts; trusted-approver checking is opt-in and production-wired for MCP only (LIMITATIONS S2-06, S2-07). Target: approver identity inside the signed approval, approver-key revocation, role-scoped dual control.

### 10. Open questions
- Is the approver's identity carried by an OIDC subject, a key, or both? *Owner: approvals. Needed before the trusted-approver registry is enforced.*
- Can the principal be a non-human org identity (workload) or only a human/org OIDC subject? *Owner: mandate.*
- How is an approver's departure propagated to the approval registry (SCIM)? *Owner: control-plane.*

---
