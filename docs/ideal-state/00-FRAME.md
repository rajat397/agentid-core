<!-- Ideal-state design frame. Index: 00-INDEX.md. Source: DESIGN.md (2026-12-22 snapshot). Read once. -->

# Agentid ideal-state design: authority as a first-class object

**Status:** Design v1, 2026-12-22. Produced by the `design-agent` from `docs/ideal-state/VISION.md` (v0.1, 2026-12-22) and the sources it names. Design only: this document changes no code and claims no capability.
**Job:** for every point P1-P21 in VISION.md, the full ten-section design: (1) context and root, (2) target behavior, (3) interfaces and data model, (4) invariants, (5) failure modes, (6) security and privacy, (7) acceptance tests with a negative control, (8) rollout slices, (9) today vs target, (10) open questions.
**Companions:** `docs/ideal-state/VISION.md` (the job), `docs/agentid-from-first-principles.md` (root cause), `docs/authority-broker/MANIFESTO.md` and `CATEGORY.md` (category and strategy), `docs/architecture/ideal-state-design.md` (the existing exhaustive HLD, referred to below as **the HLD**), `docs/LIMITATIONS.md` (the enforced today-ledger), `docs/rajat_stage_1_roadmap.md` (claim list), the agent-identity repo's `standards-matrix.md`, `threat-model.md`, and the founder Q&A transcript.
**Rule for every "today" statement:** it is sourced from `docs/LIMITATIONS.md` or the HLD §9 today/target ledger, or it is not stated. Where the two disagree, LIMITATIONS wins and the disagreement is recorded in §A.4.

**Labels used throughout:**

| Label | Meaning |
|---|---|
| `[S]` | shipped in agentid-core today, per LIMITATIONS/HLD §9 |
| `[P]` | partial: a mechanism exists but does not cover the full point |
| `[T]` | target: designed here, not shipped |
| `[E]` | design elaboration by this document beyond VISION's wording (mechanism, naming, schema); not a requirement added to VISION |
| `[A]` | explicit assumption, with what it affects |

**The one-sentence design:** one signed mandate is the only statement of intent; an external decision point turns it into a per-action verdict on a canonical envelope; a broker that holds the credentials executes only what was decided; and every verdict leaves a receipt a stranger can re-derive offline without trusting the agent, the operator, or the vendor.

---

# A. Design frame

## A.1 Root and customer

The root, unchanged from the first-principles analysis: **the unit of accountability is the account, while the unit of harm is the action.** An agent's authority is whatever its credential can reach, not what its principal intended, and the decision that would connect the two is neither enforced outside the agent nor provable after the fact. The root has three layers, and every point in this design is a mechanism against one or more of them:

1. **Ambient authority** - intent lives in a prompt, authority lives in a token (P1-P4, P9, P16).
2. **In-domain enforcement** - a gate inside the agent shares the agent's authority and can be disabled by it (P5, P6, P8).
3. **Self-attested evidence** - the record is produced by the party whose behavior is in question (P13-P15, P20).

The product form is therefore three things in one shape: **a mandate** (policy input), **an envelope** (the exact action), and **a receipt** (the decision record), decided by a **decision point outside the agent's trust domain** that **holds the credentials**.

**Customer segments** (from the HLD §0 personae, kept because they are the only segments the docs name):

| Segment | The job they hire agentid for | What this design owes them |
|---|---|---|
| Individual developer | "My routed agent cannot delete prod or leak my environment, and I can see what it did" | P17 activation, P16 classification, P21 honest claims |
| Platform / security owner | "One mandate per agent, enforced centrally, sign-off before money moves" | P1, P2, P4, P7, P8, P9 |
| Auditor / compliance | "Show me who authorized this, verifiable without your service" | P13, P14, P15, P20 |
| Data subject / affected end user | "What was authorized about me, and can it be checked in one lookup" | P15 disclosure, P13 references-not-payloads |
| Approver / on-call | "Page me only at thresholds, with the exact action, in my channel" | P7 |
| Incident responder | "Machine-speed containment that stays attributable per hop" | P2, P10, P13 |
| Agent builder / framework author | "One contract, fail-closed defaults, tools as data" | P10, P11, P16 |

**Non-user, stated plainly** (HLD §1.1): a single developer in an interactive laptop session where the harness's own gates may suffice. That is a scoping decision, not a claim that the product is useless there.

## A.2 The six invariants, as design rules

VISION's I1-I7 are the contract. Each converts into a rule this design must be checkable against:

| Invariant | Design rule this document enforces |
|---|---|
| **I1 Non-bypassability** | Every enforcement claim is scoped to a **coverage set** (P8): a path counts as covered only if the broker holds the only usable credential, the agent cannot obtain an equivalent one, and the gate is the only route. Unwired paths are reported as defects with owners. Because "no alternate credential anywhere on the host" is a deployment property, not a software property, the design defines **non-bypassability grades** and forbids claiming a grade the deployment has not proven. |
| **I2 Attenuation only** | Delegation constraints live in a lattice with a per-dimension narrowing rule; an unknown dimension is a hard error (P2). Budget consumption is hierarchical and atomic. |
| **I3 External judgment** | The decision point runs outside the agent process; the agent cannot read or write its config, keys, or binary; the gate's own configuration digest is pinned (P8). |
| **I4 Bound consent** | Approvals bind the envelope digest **and** the mandate chain head; displayed facts are derived from the envelope, not from agent prose (P7). |
| **I5 Custody** | Downstream credentials exist only in the broker; leases are issued only after an allow; the agent process never receives the secret (P9). |
| **I6 Portable proof** | A bundle plus the verifier re-checks every bound field it can and **reports exactly what it did not check**; no network call is made (P14). |
| **I7 Fail-closed honesty** | Default deny; indeterminate denies; unknown consequential capability gets approval or denial; every public claim carries a today/target split and a check (P11, P21). |

## A.3 Degree of constraint

Greenfield product surface, but the following are inherited and not negotiable by this design:

- **Harness contracts are external:** MCP JSON-RPC (stdio and streamable HTTP), Claude Code hook events, and each harness's own configuration precedence. The gate speaks them as they are.
- **Downstream APIs accept what they accept:** from scoped OAuth tokens to static keys. Brokering must degrade honestly per downstream (P9).
- **Customer infrastructure varies:** KMS/HSM, IdP, object store, SIEM, approval channels. Custody and identity are referenced, never assumed.
- **No hosted component may be required for verification** (I6). Anchoring and push channels are optional strengthening.
- **Founder constraints:** Go only (R38), MCP-first, self-hosted, Apache-2.0 open core with a separate commercial operator layer, customer-controlled evidence.
- **Founder-deferred:** multi-region evidence chains (ADR D4, 2026-12-13).

Everything else - mandate schema, envelope canonicalization, receipt format, coverage grades, approval artifacts, conformance vectors - is this design's to choose, and each choice below names its alternative.

## A.4 Reconciliation with the existing HLD

This document does not repeat the HLD. It adopts the HLD's structure and decisions, extends some, and corrects one class of today-claim. Summary:

| Area | Existing HLD position | This design | Relation |
|---|---|---|---|
| Three planes (control / gate / evidence) and the mandate-envelope-receipt trio | §0-§3 | Same | **Adopt** |
| Fail-closed on policy-unavailable; spool-full fails closed; no silent fail-open | D2, D5, §4.9 | Same | **Adopt** |
| Primary-sync / PQ-async signing; `pending_pq` never plain valid | D3, §4.1 | Same | **Adopt** |
| No multi-region chain merge until specified | D4, §5 | Same | **Adopt** |
| Bundle digest excludes signatures and `issued_at`; receipt body includes `issued_at` | D6 | Same, and re-stated as a format rule | **Adopt** |
| Widening classifier + dual control; self-approval and missing expiry are compile errors | D7, §4.13 | Same | **Adopt** |
| At-least-once downstream; `unknown` is a reconciliation state, never a silent retry | D9, §4.6 | Same | **Adopt** |
| Gateway placement is the default | D12 | Same | **Adopt** |
| Shadow mode forwards would-deny actions (except S2-01) | F3, §8 | Keeps shadow but bounds it: shadow is allowed only under custody, never for irreversible effects, and never on an unbrokered path (conflict C1) | **Extend** |
| Revocation-visibility bound as target (bundle TTL + status max-age + skew ≈ 20.5 min) | §1.2 | Same bound, but adds explicit offline status-age reporting and separates "historical validity" from "current authority" (conflict C2) | **Extend** |
| Non-bypassability stated as a gap: "routed MCP paths only; unwired paths uncovered" | §9, LIMITATIONS | Adds a formal coverage set and graded non-bypassability so the gap is measurable, not a caveat (P8) | **Extend** |
| Approval without a UI: integrate with the customer's channels | §1.1 non-goals, agent-identity AGENTS.md | Keeps the boundary; defines the signed approval artifact as the product surface and adapters as integrations (conflict C3) | **Extend** |
| Hook today-behavior in §1.1/§4.9: "unmapped hook tools allow under the caller's own permissions" | §1.1 req. 2, §4.9 row | **Contradicted by LIMITATIONS** (2026-12-12): hook is mapped-or-deny by default; `allow_unmapped` is a legacy opt-in. The §9 ledger already says this. LIMITATIONS wins; the §1.1/§4.9 lines are stale and should be corrected in the HLD | **Correct** |
| Pack projections per harness | §4.14, LIMITATIONS | Same, plus: the projection must carry a provenance index back to mandate clauses so P1's single source of truth is not split by the pack (conflict C4) | **Extend** |
| Control plane as commercial operator layer; gate-side client shipped | overview.md, LIMITATIONS | Same. This design keeps every core mechanism self-hostable and treats the operator layer as optional distribution | **Adopt** |

Where this document and the HLD disagree on a mechanism, the disagreement is in the conflict register (§A.5) with a proposed resolution - never a silent contradiction.

## A.5 Conflict register

Vision points and existing decisions genuinely conflict in five places. Each entry states the conflict, why it is real, and the resolution this design proposes.

### C1. Non-bypassability (P8, I1) vs shadow-first rollout (P17, HLD §8)

**Conflict:** P8 says no consequential effect without the decision point; "shadow" exists precisely so effects can run while verdicts are recorded, and LIMITATIONS F3 states that shadow forwards non-S2-01 denials. If an agent reaches a consequential system at all during a shadow trial, I1 is false by definition during the trial.
**Why it is real:** shadow is how false positives are measured before enforcement; removing it makes enforcement blind. Keeping it unbounded makes I1 a slogan.
**Resolution (proposed):** split *path* from *enforcement level*.
- The **path** property (P8) is binary and prior: the broker holds the credential and is the only route. Shadow is never allowed on a path that fails this.
- **Enforcement level** (shadow or enforce) is a per-mandate policy *inside* the path. Shadow means the decision runs and its verdict is recorded, but the broker may still execute for a declared subset of **reversible** effects. **Irreversible effect classes - spend, delete, deploy, privilege, export - never shadow**, extending today's S2-01 production rule to all irreversible classes.
- Shadow trials are time-boxed, carry an expiry, and are reported in the coverage ledger as "decision point installed, advisory for reversible effects", never as "enforced".
This keeps shadow's measurement value while making I1's claim honest: the agent never bypasses the decision point; the decision point's verdict is temporarily advisory for reversible effects only.

### C2. Instant revocation (P4) vs offline verification (P14, I6)

**Conflict:** P4 wants "immediate revocation ... the next call, not the next session"; P14 wants proof that verifies offline from artifacts alone. Revocation is a fact about *now*; an offline bundle is a frozen artifact. No offline artifact can prove current revocation without network access.
**Why it is real:** the docs already refuse to claim a combined bound today (HLD §1.2) and the threat model calls max token age the primary containment, not a backstop.
**Resolution (proposed):** define the two claims separately and never merge them.
- **Current authority (online):** the gate consults status at every consequential call or from a cache whose age is ≤ the declared max-age; effective bound = bundle TTL + status max-age + clock skew (HLD target ≈ 20.5 min, tunable). Push shortens it where available; push is optional.
- **Historical validity (offline):** a bundle proves the decision was valid *at decision time*, and reports the status age it relies on (`status_age_at_verification`), the token's `valid_until`, and whether any listed subject is now known revoked. Past max-age, the verifier must not present the decision as "currently valid authority" - it prints `VALID_AT_DECISION_TIME`, with the age.
"Instant" therefore means *next call, bounded by a declared max-age*, not zero latency; that is the strongest claim a distributed system can keep.

### C3. Approval experience (P7) vs "no approval UI" (scope boundary)

**Conflict:** P7 asks for approvals delivered in the approver's channel, signed by the approver, dual-controlled above thresholds; the product boundary says the core does not build an approval UI and integrates with the customer's existing workflow tool. The shipped surface already includes authenticated HTTP review endpoints and Slack buttons, so the boundary is already blurred.
**Resolution (proposed):** the product surface is the **signed approval artifact and its binding contract**, not a UI: (a) approval requests as signed data with a stable envelope digest; (b) channel adapters (Slack, ticket, IdP) that deliver and collect decisions; (c) a minimal authenticated review endpoint as a fallback for deployments without a channel, never a general-purpose console. The core never owns the approver's identity: it verifies an assertion from the customer's IdP (OIDC) plus the approver's key signature. Slack buttons are an adapter, not the product. Keep the distinction the docs already make: a **signed** approval proves a key signed; a **trusted** approver requires the registry check, and the registry is a mandate input.

### C4. One mandate object (P1) vs per-harness pack projections and legacy three-file config

**Conflict:** P1 says the mandate is the single source of truth; the shipped pack emits per-harness narrowing projections, and existing deployments configure a delegation JSONL, a profile, and tool mappings separately. Which object is authoritative when they disagree?
**Resolution (proposed):** the mandate is the only source; a projection is a compiled, narrowing artifact that must carry (a) the mandate digest it was compiled from, (b) a provenance index, and (c) a proof obligation that it is ⊆ the mandate. The gate pins the projection digest and checks the embedded mandate digest against its configured floor. The legacy three-file config is an **import** input only: the compiler wraps it into a mandate with `provenance: imported`, and after import the files are generated artifacts, not editable sources.

### C5. Credential custody (P9, I5) vs static-key-only downstreams and host-level bypass

**Conflict:** custody is what makes bypass useless, but (a) many downstream APIs accept only one static key that cannot be scoped per action, and (b) a host with shell access may hold another credential or a direct network route regardless of what the broker holds.
**Resolution (proposed):** two honest statements replace one overclaim.
- **Per-downstream:** the broker holds and injects the static key (or executes the call itself); the agent never sees it. Scope is enforced by the broker's decision, not by the downstream - and the docs must not claim downstream-enforced scoping where the downstream cannot enforce it.
- **Per-host:** non-bypassability is graded (P8): G1 credential custody only; G2 + environment scrub and gate-config integrity; G3 + egress allowlist to the broker; G4 + OS-level confinement of the agent. The product claims I1 only at the grade a deployment has demonstrated, and the coverage report states the grade. The software can guarantee G1-G2 mechanically; G3-G4 are deployment evidence, not code claims.

## A.6 Honesty method and what this document cannot claim

- Every "today" line is traceable to LIMITATIONS.md or HLD §9. Where a today-claim would be flattering but unverified, it is omitted.
- Every number is either a measured artifact with its method, or labeled `[T]` target, or `[A]` assumption. The one measured latency in the sources is the local deny path: p95 8.4 ms, n=200, 10 warm-ups excluded, nearest-rank, loopback, AMD Ryzen 3 3250U laptop, 2026-12-12 - it supports nothing beyond that.
- Receipt sizes are the measured 6.1-6.4 KB dual-signed / 1.6-1.9 KB primary-only (demo bundle, compact JSON, 2026-12-12).
- This document cannot claim: global non-bypassability, exactly-once downstream, auditor acceptance, certification, real external TSA trust today, production attestation, customer adoption, or a second-language verifier (Go only).
- Mechanisms marked `[E]` are this design's proposals, not founder decisions. Anything that changes a shipped contract is labeled and needs an ADR (index in Part G).

---

# B. The authority definition (P1-P4)
