# Standards Matrix — NIST NCCoE Concept Paper → Our Implementation

**Status:** Draft v0.1 (steering document)
**Source:** NCCoE, "Accelerating the Adoption of Software and AI Agent Identity and Authorization," DRAFT, February 2026.

This document is the credibility anchor for the project. It demonstrates, line by line, that every architectural decision traces to something NIST actually wrote — and it exposes, honestly, where we are *not* yet aligned. See also `standards-conformance.md` for MCP #2404/#2469, NIST ten tenets, and OWASP AISVS mapping.

---

> **Scope of this matrix.** This is the design map between NIST's questions and the
> architecture in `docs/architecture/overview.md` — the target system the rest of this
> documentation describes. Rows marked **Implemented** describe that architecture and the
> slice of it this repository actually builds and tests: the Validation Profile, the
> deterministic validator, hash-chained receipts and ledger, credential revocation, the
> OTel emitter, and RFC 3161 anchor verification (`internal/agentid/anchor.go`).
> Commercial erasure and anchor operators live in `agentid-enterprise`. An RFC 8693/ES256 JWT verifier slice ships in `agentid-core`;
> OIDC ID-token, SPIFFE ID, SCIM lifecycle and NGAC-style graph verification ship; SPIRE attestation, sender-constrained tokens, full NGAC/ANSI conformance and KMS/HSM remain architectural commitments with named designs,
> **not code in this repo**. Nothing here should be read as “this code is in production” — see README,
> “What exists today”.

## 1. How to read this matrix

Each row is a direct statement from the concept paper, with its page reference, followed by our implementation decision and its status.

**Status values:**
- **Implemented** — built and verified by a mutant condition
- **Partially implemented** — mechanism exists but does not cover the full NIST question
- **Planned** — scoped, not built
- **Design target** — researched or specified, but not shipped in V1
- **Deferred** — deliberately out of V1, with reason
- **Open** — NIST question we have not solved; tracked as a research item

### Status calibration

This matrix predates the clean public/private repo split. Row badges describe the **design target**, not necessarily shipped capability. The following are not shipped in `agentid-core`:

| Design target | Current status | Evidence |
|---|---|---|
| SPIFFE/SPIRE workload attestation and SVID issuance | Planned / optional commercial deployment layer | `DECISION-AGENT-VERSIONING.md`, threat-model scope |
| SPIFFE ID syntax, trust-domain allowlist and actor/attestation binding | Shipped | `internal/agentid/spiffe.go`, `spiffe-verifier-evidence.md` |
| OIDC provider, login and consent flow | Design target; not shipped | public API does not implement an IdP or consent UX |
| OIDC ID-token verification | Shipped: `iss`/`sub`/`aud`/`exp`/`iat`, nonce, `acr`, `auth_time`, `amr`, `azp` | `internal/agentid/oidc.go` |
| RFC 8693 verifier slice | Shipped: ES256 JWT, `subject_token`/`actor_token`, `act`, `may_act`, audience and time validation | `internal/agentid/oauth_token_exchange.go` |
| KMS/HSM custody, no private key in process | Design target for commercial deployment; V1 supports hardened local keys | `PRODUCTION-READY-DEFINITION.md` |
| NGAC-style graph verifier | Shipped: nodes, assignments, associations, prohibitions, privilege derivation, deny-overrides | `ngac-verifier-evidence.md` |
| Full NGAC/ANSI conformance, obligations, EPP/PIP/RAP and admin rights | Deferred; NIST IR 7987r1 is a public basis, ANSI/INCITS 499-2013 remains paywalled | `GAPS-AND-HELP.md` |
| Managed control-plane service / hosted API | Not current product; self-hosted Tier 2 only | `PRODUCTION-READY-DEFINITION.md` |
| OAuth issuer/token endpoint, `at+jwt`, `cnf`, DPoP/mTLS, RFC 9068/9700/8707/7800/9449/8705 | Researched design targets; verifier-side audience/expiry/claim checks ship, but no issuer, token endpoint or sender-constrained wire token in V1 | `oauth-verifier-evidence.md`, `standards-conformance.md` |
| OIDC IdP, login, discovery/JWKS, registration and consent UX | Design targets; ID-token verification ships | `oidc-verifier-evidence.md` |
| SCIM live client, webhook receiver and control-plane provisioning | Design targets; lifecycle payload verification ships | `scim-verifier-evidence.md` |

---

## 2. The four open-question categories (p.3–5)

NIST poses six numbered question groups. These are the open problems.

### 2.1 Identification (p.3)

| # | NIST question | Our implementation | Status |
|---|---|---|---|
| I.1 | "How might we identify AI and software agents?" (Areas of Interest, p.7) | SPIFFE ID syntax, trust-domain allowlist and actor/attestation binding verification ship in public core. SPIRE workload attestation, SVID issuance and registry mapping remain design targets. | **Partially implemented: SPIFFE ID verifier shipped; SPIRE attestation planned** |
| I.2 | "How do we ensure that access management systems can distinguish between agent and human identities?" (p.7) | Distinct subject types (`human` vs `agent`) are carried in delegations and receipts; OIDC ID-token verification now ships. SPIFFE token types remain a design target. | **Partially implemented: core subject types + OIDC verifier shipped; SPIFFE planned** |
| I.3 | Agent identity versioning — *our addition, not NIST's* | `actor.version {build, engine, model?}` is signed into delegations and receipts; receipts reference the build digest, not just the agent name. SPIFFE attestation carrier remains deferred. | **Implemented: signed version field, not SPIFFE carrier** |

### 2.2 Authentication (p.3)

| # | NIST question | Our implementation | Status |
|---|---|---|---|
| A.1 | "What constitutes a strong authentication for an AI agent?" | SPIFFE ID syntax and actor/attestation binding verification ship. Workload attestation (SPIRE), SVID issuance and mTLS/DPoP proof-of-possession remain design targets. | **Partially implemented: SPIFFE ID verifier shipped; attestation/PoP planned** |
| A.2 | "How do we handle key management for agents?" | V1 signs with caller-owned local keys; Tier 2 permits hardened local keys with rotation. KMS/HSM non-exportable custody and automatic rotation are commercial deployment targets, not shipped. | **Partially implemented: local signer shipped; KMS/HSM planned** |
| A.3 | "Issuance, update, and revocation?" | Signed delegations, profile digests, status lists, `RefreshStatus`, and SCIM lifecycle payload verification ship. Live SCIM sync, SVID mint, ≤15-minute SVID rotation and hosted `/agents/{id}/revocation` are design targets. | **Partially implemented: revocation/status + SCIM verifier shipped; SVID lifecycle planned** |
| A.4 | Revocation propagation lag — *our addition* | `max_status_age` freshness and fail-closed PEP behavior are implemented. SPIRE revocation-list propagation remains a design target. | **Partially implemented: freshness bound shipped; SPIRE propagation planned** |

### 2.3 Authorization (p.4)

NIST's seven authorization sub-questions, mapped one-to-one. This is the densest alignment in the project.

| # | NIST question (p.4) | Our implementation | Status |
|---|---|---|---|
| Z.1 | "How can zero-trust principles be applied to agent authorization?" | SP 800-207 is explicitly cited by NIST (p.8). Tenet-by-tenet mapping in §4a below. Shipped: per-delegation least privilege with per-action validation, signed approvals, explicit (action, system) pairs, ES256 + ML-DSA-65 signatures. Shipped wire slices: RFC 8693/ES256 JWT verification, OIDC ID-token verification and SPIFFE ID/binding verification. Planned/design targets: SPIRE attestation, SVID issuance, OAuth issuer/client, OIDC consent UX and DPoP/mTLS. **Per-action evaluation is stricter than the tenet's per-session baseline** — recorded so an auditor finds a documented difference, not a discrepancy. | **Partially implemented: core zero-trust controls shipped; identity/wire tenets planned** |
| Z.2 | "Can authorization policies be dynamically updated when an agent context changes?" | NGAC event-driven updates are a design target. V1 uses explicit (action, system) permission pairs, numeric caps, time windows, approval thresholds, and signed approvals; the private control plane supports policy refresh in the commercial layer. | **Partially implemented: deterministic policy shipped; NGAC design target** |
| Z.3 | "How do we determine sensitivity levels of data when aggregated by an agent, and whether users are authorized to access the aggregated response?" | **Not solved.** Requires inference over aggregate content, which we cannot evaluate at the authorization layer. We expose `personal_data_refs` so aggregation can be detected post-hoc, but do not gate on it pre-emptively. | **Open** |
| Z.4 | "How do we establish 'least privilege' for an agent, especially when its required actions might not be fully predictable when deployed?" | Constraints are mandatory on every delegation — an unbounded grant is rejected by the validator (`constraints must be an object`). For unpredictable actions, the requester must specify an action allowlist and a numeric cap; anything exceeding the cap requires fresh human approval. This converts "least privilege under uncertainty" into "least privilege with a hard ceiling and a human at the boundary." | **Implemented** |
| Z.5 | "What are the mechanisms for an agent to prove its authority to perform a specific action?" | Signed, chained, constraint-bearing delegation records and receipts are shipped. RFC 8693-style ES256 JWT request/claim verification ships as a verifier slice; token issuance/exchange endpoint and SVID binding remain design targets. | **Partially implemented: proof model + RFC 8693 verifier shipped; issuer/SVID planned** |
| Z.6 | "How might an agent convey the intent of its actions?" | Constraint sets carry intent (allowed actions, systems, amounts, time windows). The action name itself (`ad.credit.purchase`) is part of the signed record. V1 carries **structured intent**; natural-language intent declaration is not implemented. | **Partially implemented** |
| Z.7 | "How do we handle delegation of authority for 'on behalf of' scenarios?" | Signed multi-hop delegations with depth cap 3 and constraint attenuation are shipped. The RFC 8693 verifier accepts `subject_token`/`actor_token`, validates `may_act`, parses nested `act` as informational-only, and enforces our depth cap; token issuance/exchange endpoint remains a design target. | **Partially implemented: verifier slice shipped; token endpoint planned** |
| Z.8 | "How do we bind agent identity with human identity to support 'human-in-the-loop' authorizations?" | Signed approvals bind delegation, action envelope, schema/manifest digests, nonce, expiry, and approver key. OIDC ID-token validation of `acr`/`auth_time`/nonce now ships; provider-mediated consent UX remains a design target. | **Partially implemented: approvals + OIDC ID-token checks shipped; consent UX planned** |

### 2.4 Auditing and non-repudiation (p.5)

| # | NIST question | Our implementation | Status |
|---|---|---|---|
| L.1 | "How can we ensure that agents log their actions and intent in a tamper-proof and verifiable manner?" | Append-only, hash-chained ledger per fleet. Agents never write it — the PEP does. Chain head externally anchorable — Chain heads can be stamped by an independent RFC 3161 TSA and `VerifyAnchor` re-checks the binding offline (`internal/agentid/anchor.go`); production anchor orchestration is commercial `agentid-enterprise`. | **Implemented** |
| L.2 | "How do we ensure non-repudiation for agent actions and binding back to human authorization?" | Every receipt references a `delegation_id`; every delegation references an `approval` record; every approval records who approved, when, method, and context. The chain is hash-linked so no link can be silently broken. | **Implemented** |
| L.3 | Tamper-evidence vs. tamper-proofing — *our honest framing* | We deliver **tamper-evidence with external anchoring**, not tamper-proofing in the absolute sense. A fully compromised control plane could rewrite unanchored history; anchoring (RFC 3161 timestamp over the chain head) prevents that from being undetectable; the anchor is reproducible by any party holding the ledger and the TSA's response. This distinction is stated in every customer-facing artifact. | **Implemented** |
| L.4 | Log intent, not just action | Receipts carry the action type, resource attributes, constraint evaluations, and outcome. The delegation carries the authorized intent. Both are retained. | **Implemented** |

### 2.5 Prompt injection prevention and mitigation (p.6)

| # | NIST question | Our implementation | Status |
|---|---|---|---|
| P.1 | "What controls help prevent both direct and indirect prompt injections?" | **Not our layer.** Injection prevention belongs to model and prompt-layer defenses. We do not claim to prevent it. | **Deferred** |
| P.2 | "After prompt injection occurs, what controls/practices can minimize the impact of the injection?" | This is the load-bearing NIST question for us. Impact minimization ships via hard numeric caps, mandatory human approval above threshold, action and system allowlists, and delegation expiry. Receipt-based detection of untrusted initiating input remains a design target. | **Partially implemented: controls shipped; receipt-based detection planned** |
| P.3 | Injection-aware detection — *our extension* | Receipts record the action's initiating context. Where the customer's systems tag inputs as untrusted (e.g. support tickets), the control plane can flag receipts whose authority was exercised on untrusted-origin data without approval. | **Planned** |

---

## 3. The four Areas of Interest (p.7)

| Area of Interest (NIST p.7, quoted) | Our implementation | Status |
|---|---|---|
| **"Identification of AI and Software Systems."** "Explore available means to identify software and AI agents such that access management systems can distinguish between agent and human identities and effectively manage the range of actions an agent may take from controlled human-in-the-loop approval to autonomous action in response to an input." | Distinct agent/human subject types, signed approvals and SPIFFE ID verification ship; SPIRE attestation/SVID issuance remain design targets. | **Partially implemented: subject types + SPIFFE ID verifier shipped; SPIRE planned** |
| **"Authorization of AI Systems."** "Leveraging standards such as OAuth 2.0 and its extensions and policy-based access control mechanisms, to manage how rights and entitlements are granted to software and AI agents and to enforce access decisions based on the identity of the AI agent." | Deterministic validator, signed delegations, PEP enforcement and an RFC 8693 verifier slice are shipped. A full OAuth issuer/client stack and NGAC policy plane remain design targets. | **Partially implemented: proof + verifier shipped; OAuth issuer/NGAC planned** |
| **"Access Delegation."** "Link specific user identities to AI agents or software systems to support effective delegation controls and maintain accountability for the actions of automated systems." | The delegation record is literally this: a signed link from a specific user identity to a specific agent, carrying effective delegation controls, and maintained in a ledger that holds the agent accountable for its actions. | **Implemented** |
| **"Logging and Transparency."** "Link specific AI agent and software systems actions to the identity of the non-human entity and enable effective visibility into the actions taken, data generated, and outcomes of automated activities within a given system, platform, or network." | Signed receipts and offline evidence bundles link action → agent identity → delegation → approval → outcome. Public `POST /receipts` query surface is not shipped; use the offline verifier and evidence bundle. | **Partially implemented: evidence shipped; hosted query surface not shipped** |
| **"Tracking Data Flows of an AI System."** "Track and maintain provenance of user prompts and data input sources to support risk determinations and policy decisions regarding actions to be taken by an AI Agent." | `personal_data_refs` on resources and commercial erasure/tombstone workflows are shipped; customer data-source registry integration remains deployment work. | **Partially implemented** |

---

## 4. The standards NIST names (p.7–8)

NIST lists six standards it "is currently considering." The rows below distinguish shipped integration, design targets, and deferred standards. This table is the direct answer to "what did you actually build?"

| NIST-named standard | NIST's stated role (p.7–8) | Our use | Status |
|---|---|---|---|
| **Model Context Protocol (MCP)** | "A protocol that enables AI models and agentic systems to discover, access, and interact with external tools, data sources, and services in a consistent and structured manner. The MCP protocol relies on existing identity standards such as OAuth and OIDC for rights delegation and authentication." | Primary integration surface. `agentid wrap` is a stdio MCP PEP; HTTP proxy, policy metadata and new wire extensions remain targets. | **Partially implemented: stdio wrapper shipped; HTTP/wire profile planned** |
| **OAuth 2.0/2.1 + extensions** | "An authorization standard that can be used to support access control objectives... At this time, OAuth is integrated into the MCP as the primary method for authorizing agentic access. The specification follows the draft OAuth 2.1 standard." | Standard researched; public core ships an RFC 8693/ES256 JWT verifier with `subject_token`/`actor_token`, `act`, `may_act`, audience and time validation. No OAuth server, token endpoint, JWKS discovery or sender-constrained tokens. | **Partially implemented: verifier slice shipped; issuer/AS stack not shipped** |
| **OpenID Connect (OIDC)** | "An interoperable authentication protocol... provides a consistent way for expressing authentication, consent, and authorization information through identity tokens that can support access outcomes related to Agents or users when interacting with Agents." | Public core ships an OIDC ID-token verifier for `iss`, `sub`, `aud`, `exp`, `iat`, nonce, `acr`, `auth_time`, `amr`, and `azp`. IdP, login, discovery/JWKS, registration and consent UX do not ship. | **Partially implemented: ID-token verifier shipped; IdP/consent stack not shipped** |
| **ANSI/INCITS 499-2013 (NGAC–FA)** | **Not named by NIST's concept paper by designation**, but "NGAC" is named at p.8 and SP 800-162 cites NGAC's normative spec as [ANSI499]. **NGAC–FA is paywalled and has NOT been read.** Our NGAC usage is therefore *cited, not verified* | Cited, **not verified** (paywalled) |
| **NIST SP 800-162** (ABAC guide) | Not named by the concept paper, but supplies the ABAC model and reference architecture our policy plane is built on. Provides PDP/PEP/PAP/PIP naming, and includes NPEs as ABAC subjects | Partially implemented: PDP/PEP roles, deterministic policy and deny-overrides combining ship; historical Q8 is resolved in code but deferred parts of full ABAC remain |
| **SPIFFE / SPIRE** | "A framework for issuing and managing cryptographic identities to workloads and SPIRE Runtime Environment (SPIRE) is an implementation of SPIFFE that provides APIs for workload attestation. Together they represent one way in which agent workloads could be identified and authenticated." | Public core ships SPIFFE ID syntax, trust-domain allowlist and actor/attestation binding verification. SPIRE workload attestation, SVID issuance, rotation and revocation do not ship. | **Partially implemented: SPIFFE ID verifier shipped; SPIRE stack not shipped** |
| **SCIM** | "A standard that defines RESTful APIs and JSON schemas for automating the provisioning, deprovisioning, and lifecycle management of identities across systems. While SCIM does not provide authentication or authorization, it does provide a potential way to create, update and revoke agent identities across systems." | Public core ships SCIM User/PATCH lifecycle payload verification and PII-free deactivation intents. Live SCIM client, webhook receiver and connected-system provisioning remain private/deferred. | **Partially implemented: lifecycle verifier shipped; provisioning stack not shipped** |
| **NGAC** | "An attribute-based access control standard that represents access control policies in a unified graph of users, objects, attributes, and policy classes... NGAC also supports event driven policy updates, native delegation and least privilege making it suitable for agentic systems." | Public core ships an NGAC-style graph verifier for one policy class, users/objects/attributes, assignments, associations, prohibitions and deny-overrides, based on NIST IR 7987r1. ANSI conformance, obligations, EPP/PIP/RAP and admin rights remain deferred; ANSI/INCITS 499-2013 is paywalled/unverified. | **Partially implemented: NGAC-style verifier shipped; ANSI conformance not claimed** |

### Also referenced by NIST (p.8)

| NIST reference | Our alignment |
|---|---|
| **NIST SP 800-207 Zero Trust Architecture** | Architecture principles (§2.1 tenets, mapped in §4a) **and the primary grounding for our threat model** (§5.7, which names the attacker-coerces-an-agent and agent-impersonation threats explicitly). Note: the tenet's grant baseline is per-session with event-driven re-evaluation; our implementation evaluates per action, which is stricter — recorded rather than implied. |
| **NIST SP 800-63-4 Digital Identity Guidelines** | **Human identity plane only.** §1.1: "For this publication, 'person' refers only to natural persons" and these guidelines "do not explicitly address some subjects... including, but not limited to, machine-to-machine authentication, interconnected devices (e.g., IoT devices), or **access to Application Programming Interfaces (APIs) on behalf of subjects**." Our agent identity plane is therefore **outside this guideline's scope by its own terms** — which is precisely why the 2026 concept paper exists. We use it for the customer's IdP integration: federation is **FAL**-governed (§3.3.2.3; FAL2 covers assertion-injection attacks, relevant to our approval binding), the human's authentication is **AAL**-governed, and `acr` is the OpenID Connect Core carrier for that assurance level (SP 800-63-4 does not define ACR). |
| **NISTIR 8587 Protecting Tokens and Assertions from Forgery, Theft, and Misuse** | **§5.3.1.6 Workload Protections** — "Workload identities — including non-person entities, automated services, and machine-to-machine processes — MUST use tightly scoped, short-lived tokens... and SHOULD use sender-constrained mechanisms (e.g., mTLS, DPoP) whenever feasible. **Incorporating SPIFFE-based workload identities strengthens this model** by eliminating long-lived static credentials altogether." This is our workload-identity plane, specified by NIST. **§5.3.1.5 Token Protection** — "All tokens MUST be strictly protected from exposure in system logs, CI/CD pipelines... Any detected exposure of tokens should be treated as a security incident" (grounding for Mutant M1). **§5.2.1.1 Assertion and Token Contents** — seven mandatory contents: issuer identifier, subject/client identifier, audience identifier, issuance time, validity time window, assertion or token identifier or nonce (replay prevention), authentication time. **§5.3.1.2 Token Revocation** — "when short-lived access tokens are coupled with refresh tokens or reauthentication requirements, CSPs and agencies can substantially limit the time for which a compromised token is valid" (grounding for max token age as primary containment). **Note: §1.1.1 excludes AI agent access risks from scope** — "NIST and CISA recognize this gap". |

### 4a. SP 800-207 tenet-by-tenet mapping

NIST cites SP 800-207 as a guideline it "will also apply" (concept paper, p.8).
We map each tenet to our implementation, with the honest gap where we are
stricter or narrower than the source.

| Tenet (SP 800-207 §2.1) | Source language | Our implementation | Status |
|---|---|---|---|
| **1** — All data sources and computing services are resources | "an enterprise may decide to classify personally owned devices as resources if they can access enterprise-owned resources" | Tool mappings, profiles, delegations and receipts are operator/configuration resources; a full resource registry is design target | Partial |
| **2** — All communication secured regardless of network location | "Network location alone does not imply trust... trust should not be automatically granted based on the device being on enterprise network infrastructure" | PEP decisions do not trust network position; transport security, mTLS and DPoP are deployment/design targets | Partial |
| **3** — Access granted on a **per-session** basis, least privilege | "This could mean only 'sometime recently'... and may not occur directly before initiating a session or performing a transaction with a resource." "authentication and authorization to one resource will not automatically grant access to a different resource" | Signed delegation records with expiry and per-action validation; audience restriction and explicit (action, system) permission pairs ship | Implemented, **stricter than the source** |
| **4** — Access determined by dynamic policy over observable state | "client identity can include the user account (or service identity) and any associated attributes assigned by the enterprise to that account or artifacts to authenticate automated tasks" | Constraints, request context and verified SPIFFE ID binding drive deterministic decisions. SPIFFE SVID as workload credential remains a design target | Partial |
| **5** — No asset is inherently trusted; posture evaluated per request | "The enterprise evaluates the security posture of the asset when evaluating a resource request" | Attestation-before-identity is an architectural target; V1 uses signed delegations and caller-owned keys | Planned |
| **6** — Authentication/authorization dynamic, strictly enforced, cryptographically strong | Re-authentication triggers: "time-based, new resource requested, **resource modification**, anomalous subject activity detected" | ES256 + ML-DSA-65 signatures, signed approvals, schema-drift denial and per-action evaluation ship. RFC 9068 `at+jwt`, mTLS and DPoP do not | Partial |
| **7** — Collect information about current state to improve posture | "This data can also be used to provide context for access requests from subjects" | Receipt ledger and OTel reconciliation ship; anomaly detection over receipt patterns remains open | Partial |
| **Scope limit** | "These tenets apply to work done within an organization... and not to anonymous public or consumer-facing business processes" | Enterprise-controlled agents only. Consistent with the concept paper's own scope | Implemented |

### Dependencies NIST did not name, but we track

OAuth 2.1 inherits most of its normative *security* requirements from RFC 9700
(the OAuth 2.0 Security Best Current Practice), which NIST's concept paper does
not name. Three of our earlier citations attributed RFC 9700's requirements to
OAuth 2.1 itself. Corrected in `verification-log.md` §V7.1.

| Standard | Why we track it | Status |
|---|---|---|
| **RFC 9700** — OAuth 2.0 Security BCP | Source of the audience-restriction, sender-constraining, refresh-token-replay and privilege-restriction requirements that OAuth 2.1 inherits | Verifier-side audience restriction and expiry validation shipped; sender-constraining and refresh-token-replay controls remain design targets |
| **RFC 8707** — Resource Indicators | Mechanism for telling the AS the intended resource server (`resource` parameter) | Planned; product uses explicit audience fields, not OAuth `resource` wire parameter |
| **RFC 9068** — JWT Profile for Access Tokens | Defines `at+jwt` and the `aud` claim | Planned; `at+jwt` not implemented |
| **RFC 7800** — Proof of Possession (`cnf` claim) | Defines `cnf.x5t#S256` (mTLS) and `cnf.jkt` (DPoP) | Planned; `cnf` not implemented |
| **RFC 9449 / RFC 8705** — DPoP / mTLS | Sender-constraining mechanisms | Planned; not shipped |
| **RAG and LLM-only architectures out of scope (p.6)** | We explicitly refuse to issue identities to RAG-only or LLM-only architectures in V1. |
| **External untrusted agents out of scope (p.8)** | We do not attest agents outside the customer trust domain. |

---

## 5. The three NIST use cases (p.8)

| NIST use case (p.8) | Our coverage | Notes |
|---|---|---|
| **Enterprise AI agents to improve workforce efficiency and decision making** — "agents and software will need delegated and managed access to multiple data sources to take actions based on user prompts or inputs" | Full | This is the primary V1 target: agents with delegated, managed access to multiple data sources. The delegation + constraint + receipt model is designed for exactly this. |
| **Enterprise AI agents for security** — "analyze security information and either take or recommend security actions... with an elevated risk due to the sensitivity of security data" | Full | Same primitives, stricter policies. This use case drives the `requires_human_approval_above` default for privileged actions. |
| **Enterprise AI agents for software development and deployment** — "how entitlements and authorization are supported in automated deployment pipelines that use AI Agents" | Partial | Agent-driven deployment is supported by the same model. The gap: deployment pipelines need **pipeline-stage** semantics (this agent may deploy to staging but not production) which we express as system allowlists rather than as first-class pipeline stages. Planned. |

---

## 6. Desired outcomes (p.8) and how we participate

NIST's stated desired outcomes (p.8, lines 183–193):

| NIST desired outcome | Our participation |
|---|---|
| "Provide a better understanding of how agents can be deployed in line with identity and authorization standards and best practices to help agencies and enterprise maximize value and minimize risk" | We publish a reference implementation and pilot findings. |
| "Create relationships and mechanisms to provide feedback to standards development entities as they advance and evolve standards in the agentic ecosystem" | We submit implementation-derived feedback to AI-Identity@nist.gov. Our open-question answers (Z.3, P.1, S2) are the specific items we can contribute evidence on. |
| "Identify and communicate risks and opportunities associated with real-world deployments of Agentic AI solutions" | Pilot findings, published, including negative results. |
| "Provide detailed implementation resources that can enable more rapid adoption of agentic technology" | Our documentation set *is* the implementation resource. |

NIST's final deliverable (p.8, line 182): "the ultimate deliverable will be a practice guide detailing example implementation details built in the NCCoE laboratories using commercially available technologies."

**Our position:** we intend to be a candidate source of implementation detail for that practice guide, and to submit the pilot evidence that informs it. NIST states community input "will inform subsequent project planning activities, which could include development of a draft project description and a call for collaborators" (p.1).

**Unverified status:** as of this writing we have not confirmed whether a draft project description or call for collaborators has been published following the April 2, 2026 comment deadline. **This must be checked before any customer-facing or investor-facing claim about NIST engagement.** Tracked as an open checklist item in the Verification Log.

---

## 7. Where we are behind NIST

Honest accounting. These are the places where NIST's question is broader than our V1 answer.

| NIST question | Our gap | Why | Plan |
|---|---|---|---|
| Z.3 — data sensitivity in aggregated agent responses | We cannot evaluate sensitivity of content an agent aggregated | Requires inference over content, not attributes | Open research item; contribute findings to NIST |
| P.1 — preventing prompt injection | Out of layer | Model/prompt concern | Not our product; we state the boundary explicitly |
| Z.6 — conveying intent | Structured intent only, no natural-language intent | NL intent requires an interpretation layer we have not built | V2 candidate |
| Z.2 — dynamic policy on context change | Partial — fixed dimensions only | Open-ended context needs a semantic layer | V2 candidate; pilot data to size it |
| Use case 3 — deployment pipelines | System allowlists, not pipeline stages | Requires a domain model we have not validated | Validate with a deployment-focused pilot |
| Tamper-*proofing* | Tamper-*evidence* with anchoring | Absolute tamper-proofing is not achievable in a software system | Stated explicitly; never overclaim |
| Multi-org federation | Single trust domain | Federation requires attesting agents we cannot control | Out of V1 by NIST's own scope exclusion |

---

## 8. Citation discipline

Every row in this document cites a page in the concept paper. Where we have made an assertion NIST does not make, it is marked *"(our addition)"*. No statistic appears in this document that is not either (a) a direct quotation from the concept paper, (b) a standard named by the concept paper, or (c) explicitly labeled as our own derived reasoning.

Secondary market figures (Gartner, Databricks, Deloitte, survey percentages) are deliberately absent. See the Verification Log (`docs/reference/verification-log.md`).

---

*Next: [`verification-log.md`](verification-log.md) · [`../architecture/overview.md`](../architecture/overview.md) · [`../security/threat-model.md`](../security/threat-model.md)*
