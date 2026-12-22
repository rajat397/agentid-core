# Ideal state, derived from first principles

**Status:** vision brief v0.1, 2026-12-22. Input to the `design-agent` subagent.
**Companions:** `docs/agentid-from-first-principles.md` (root cause), `docs/authority-broker/MANIFESTO.md` (category), `docs/authority-broker/CATEGORY.md` (strategy).
**Rule:** every point is target-state. Where "today" is stated, it comes from `LIMITATIONS.md` or the founder Q&A, and it is a gap to close, not a claim.

---

## 0. The derivation

Root cause: the unit of accountability is the account, while the unit of harm is the action. An agent's authority is whatever its credential can reach, not what its principal intended, and the decision that would connect the two is neither enforced outside the agent nor provable after the fact.

That root has three layers: ambient authority (intent in a prompt, authority in a token), in-domain enforcement (a gate that shares the agent's authority), and self-attested evidence (logs written by the actor).

The ideal state is the world where all three are gone:

> **Authority is a first-class object: defined once by the principal, enforced outside the agent, and provable to anyone afterwards.**

Everything below follows from six invariants. A design that breaks one is wrong regardless of how convenient it is.

- **I1 Non-bypassability.** No consequential effect without passing the decision point.
- **I2 Attenuation only.** Authority can narrow along delegation, never widen.
- **I3 External judgment.** The decision runs outside the trust domain of the thing being decided about.
- **I4 Bound consent.** Human approval is bound to the exact action, not a description of it.
- **I5 Custody.** Credentials that cause the effect never enter the agent process.
- **I6 Portable proof.** Evidence verifies from artifacts alone, offline, without trusting the producer.
- **I7 Fail-closed honesty.** Unknown consequential capability gets approval or denial; public claims never exceed proven behavior.

---

## 1. The authority definition

### P1. The mandate is one signed, readable object
**Root:** intent must be an enforceable object, or authority defaults to possession.
**Target:** one versioned, human-readable, signed mandate per agent expressing principal, agent identity, environment, purpose, systems, effect classes, budgets and caps, data classifications, prohibitions, approval thresholds and roles, break-glass, expiry and session scope, evidence retention, and recertification. It compiles into the delegation chain, validation profile, tool classifications, credential policy, approval routes and lifecycle rules. Mandates are Git-versioned, simulated in shadow, approved, rolled out and recertified.
**Invariants:** one source of truth; every compiled artifact traceable to a mandate clause; no unstated default allow.
**Accepted when:** a mandate change produces a diff of compiled artifacts plus a shadow verdict delta, and a reviewer can answer "why was this allowed" from the mandate alone.
**Today:** three operator-authored artifacts (delegation, profile, tool mapping); no plain-language mandate path.

### P2. Delegation only narrows, provably
**Root:** if a hop can widen, the root problem returns at every hop.
**Target:** a child is equal or narrower than its parent on every dimension: permissions, systems, caps, time windows, data classes, approvers, expiry. The intersection is correct by construction and by test, including the interaction of predicates, budgets and approval obligations.
**Invariants:** monotonic narrowing; no implicit Cartesian-product widening (the action x system lesson); budgets accounted across hops; time windows intersect.
**Accepted when:** property-based tests over random mandates show no child exceeds its parent; adversarial vectors pass; the "$2,000 becomes $6,000 across three hops" case is denied.
**Today:** attenuation tests exist for creation, audience, stage and pack projection; the full matrix is unproven.

### P3. Typed predicates and budgets are exact
**Root:** an over-grant from a type or combination bug is silent, not a crash.
**Target:** every constraint is typed, evaluated against the envelope, and combined deny-overrides. Budgets are consumed atomically. An unknown or unparseable attribute yields indeterminate and blocks. No type confusion between string and number, no unit mismatch.
**Accepted when:** a full predicate truth table, fuzz corpus and cross-language vectors pass; a malformed attribute can never satisfy a bound by accident.

### P4. Authority has a lifecycle
**Root:** a credential that outlives its task is standing authority.
**Target:** structural expiry; immediate revocation (status lists, short-lived tokens, push where available); key rotation without downtime; periodic recertification; break-glass with receipts and review; a kill switch per agent and per mandate.
**Invariants:** a revoked or expired mandate stops the next call, not the next session; an offline bundle states the status age it relies on.
**Accepted when:** revoking mid-session denies the next call with a receipt; no cache extends a revocation beyond its declared bound; rotation has a tested overlap.
**Today:** expiry plus partial status lists; anchoring is operator-scheduled.

## 2. The actors

### P5. Principal, agent and approver are distinct signed roles
**Root:** if the agent can speak as its principal, nothing downstream matters.
**Target:** three identities with different evidence: principal (human or org, OIDC), agent (workload, attestation-backed), approver (a human authorized to approve this class of action). The agent cannot assert principal or approver identity. "Acts for" is an explicit delegation, never an implied header.
**Accepted when:** tests reject an agent-signed approval, a self-asserted principal, and an approver without the role.

### P6. Agent identity is attested, not declared
**Root:** a name in a config is not an identity.
**Target:** workload attestation (SPIFFE-style) verified at decision time; attestation digest bound into the receipt; development attestors impossible in production.
**Today:** dev attestor is explicitly not for production.

### P7. Approval is bound, single-use and contextual
**Root:** consent to a description is not consent to an action.
**Target:** approval bound to the envelope digest; shows the exact action, amount, resource, mandate, chain and reason; delivered in the approver's existing channel (Slack, ticket, identity workflow); signed by the approver; single-use; expiring; dual approval above thresholds; break-glass explicit. Signed approval is distinguished from *trusted* approver.
**Accepted when:** replaying an approval on a different action fails; an expired approval fails; an unauthorized approver fails; one approval cannot authorize two executions.

## 3. Enforcement

### P8. There is exactly one path
**Root:** a gate the agent can go around is advisory.
**Target:** the agent holds no standing downstream credential, and the only way to reach the effect is through the decision point. Enforcement lives outside the agent process (gateway, broker, harness host). Configuration precedence cannot be flipped by the agent.
**Invariants:** I1 and I3. Unwired paths are treated as a defect, not a caveat.
**Accepted when:** a red-team agent that tries to disable, bypass or rewrite the gate cannot reach downstream; environment inspection shows no usable downstream secret in the agent.
**Today:** routed MCP paths only; unwired paths are uncovered.

### P9. Credentials are brokered just in time
**Root:** custody is what makes bypass useless.
**Target:** the broker holds the downstream credential. On allow it issues a short-lived, narrowly scoped credential (or makes the call itself). The agent never sees the secret. Static-key-only downstreams are held by the broker. Leases are revocable.
**Accepted when:** a compromised agent cannot exfiltrate the credential it never had; a credential exists only after an allow.

### P10. The envelope is canonical and the executed action is the decided action
**Root:** a decision on a different action than the one that runs is theatre.
**Target:** deterministic typed serialization; stable digest; operator-owned fields override anything agent-supplied; tool and schema version pinned. No TOCTOU between decision and execution.
**Accepted when:** an agent-supplied authority field is ignored, a schema change blocks, and the digest of what ran equals the digest of what was decided.

### P11. Decision semantics are explicit and explainable
**Root:** an implicit allow is a bug with good manners.
**Target:** deny-overrides; stage ceilings; provenance; unknown consequential capability to approval or denial; every verdict carries a machine-readable reason and a human explanation. Deterministic: same inputs, same verdict.
**Accepted when:** every branch has a test and a recorded decision can be re-derived.

### P12. Concurrency, replay and crashes are safe
**Root:** an authorization that can be spent twice is not an authorization.
**Target:** atomic consumption of approvals, nonces and budgets; no double-spend under parallel requests; idempotent retries; crash consistency: a crash yields `not_executed` or an explicit unknown, never a silent success. Exactly-once downstream is not claimed; at-most-once for the authorization side is.
**Accepted when:** N parallel requests with one approval execute exactly one; a kill -9 mid-flight leaves a truthful receipt.

## 4. Evidence

### P13. The receipt is the decision record
**Root:** the missing object is the decision, not the log line.
**Target:** a versioned, signed, hash-chained record binding actor, principal, mandate and chain head, policy version, envelope digest, approval, stage, provenance, downstream outcome and times. ES256 plus ML-DSA-65. References and digests, never raw sensitive payloads. Every verdict, allow and deny, produces one.
**Accepted when:** tampering any bound field fails verification; a schema compatibility suite passes.

### P14. Anyone can verify offline, and re-derive the verdict
**Root:** evidence the producer can change is testimony.
**Target:** given only a bundle and a verifier, a third party re-checks signatures, chain, attenuation, predicates, status age, policy digest and envelope digest, and re-derives the verdict without network access. The verifier reports exactly what it did not check.
**Accepted when:** a fresh machine with no network verifies a good bundle, rejects a modified one, and re-derives the same verdict.

### P15. Evidence has a lifecycle
**Root:** proof that disappears (or leaks) fails the second half of the job.
**Target:** customer-controlled immutable storage or SIEM; retention and legal hold per policy; erasure of personal data that preserves the chain (redaction recorded, hashes intact); external timestamp anchoring on a schedule; export in an open format. Disclosure to the principal is plain-language: what the agent did, who allowed it, what was denied.
**Today:** anchoring is operator-scheduled; the demo anchor is an own mock, not an external TSA.

## 5. Operating it

### P16. Tools are discovered and classified, not hand-mapped
**Target:** tools register once per harness or gateway; effects are classified (read, write, spend, deploy, delete, export, privilege); new tools inherit policy; unknown consequential defaults to approval or denial; schema drift is detected.

### P17. Activation reaches a real denied receipt fast
**Target:** install once per harness, gateway or workspace; one paste-in config; accountless local activation; a doctor that checks config, keys, delegation, tools, policy and downstream; shadow mode first; a mandate-pack library; dry-run migration. The metric is time to first denied receipt, not signups.

### P18. Operations are bounded and fail closed
**Target:** a p95 latency budget, HA self-hosted deployment, OTel-compatible spans and metrics, capacity limits, upgrade and migration paths, DoS resistance. A broker outage denies or queues per declared policy; it never silently allows.

### P19. The broker is the most privileged component
**Target:** least privilege for itself; keys protected (KMS/HSM where available); no development signers in production; signed releases and SBOM; a threat model covering a compromised agent, approver and broker, collusion, replay, downgrade, and prompt injection inside approval context. The three mutants (credential leakage, audit reconstruction, right to be forgotten) pass.

### P20. Interoperability is the point
**Target:** OAuth 2.1 and RFC 8693, SPIFFE-style identity, MCP, OIDC, SCIM, an open receipt and mandate format with conformance vectors, and a NIST mapping that includes gaps. The verifier is the reference, not a proprietary console.

### P21. Claims never exceed proof
**Target:** every public claim carries a today/target split and a check. No certification, customer or endorsement claims that are not true. Honesty phrases are pinned by tests.

---

## Brief for the design agent

For **every point P1–P21**, produce a detailed design with these sections:

1. **Context and root** - what problem the point solves, in one paragraph.
2. **Target behavior** - the ideal, concretely.
3. **Interfaces and data model** - types, schemas, CLI/API surfaces, where it lives.
4. **Invariants** - testable statements.
5. **Failure modes** - how it breaks, what the system does then (fail closed), and the blast radius.
6. **Security and privacy** - the threat cases specific to this point.
7. **Acceptance tests** - the test that would prove it, including a negative control.
8. **Rollout slices** - the smallest first slice, and what it unlocks.
9. **Today vs target** - the honest gap from `LIMITATIONS.md`.
10. **Open questions** - what remains unproven.

Rules: no invented metrics, customers or certifications; mark assumptions; prefer the smallest complete design over the most impressive; if two points conflict, say so and propose the resolution. Write the full design to `docs/ideal-state/DESIGN.md` and return a summary plus the conflicts and open questions.
