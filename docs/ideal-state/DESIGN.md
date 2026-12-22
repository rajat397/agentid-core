# Agentid ideal-state design: authority as a first-class object

**Status:** Design v1, 2026-12-22. Produced by the `design-agent` from `docs/ideal-state/VISION.md` (v0.1, 2026-12-22) and the sources it names. Design only: this document changes no code and claims no capability.
**Job:** for every point P1-P21 in VISION.md, the full ten-section design: (1) context and root, (2) target behavior, (3) interfaces and data model, (4) invariants, (5) failure modes, (6) security and privacy, (7) acceptance tests with a negative control, (8) rollout slices, (9) today vs target, (10) open questions.
**Companions:** `docs/ideal-state/VISION.md` (the job), `docs/agentid-from-first-principles.md` (root cause), `docs/authority-broker/MANIFESTO.md` and `CATEGORY.md` (category and strategy), `docs/architecture/ideal-state-design.md` (the existing exhaustive HLD, referred to below as **the HLD**), `docs/LIMITATIONS.md` (the enforced today-ledger), `docs/rajat_stage_1_roadmap.md` (claim list), the agent-identity repo's `standards-matrix.md`, `threat-model.md`, and the founder Q&A transcript.
**Rule for every "today" statement:** it is sourced from `docs/LIMITATIONS.md` or the HLD §9 today/target ledger, or it is not stated. Where the two disagree, LIMITATIONS wins and the disagreement is recorded in §A.4.
**Working files:** this is the compiled v1 snapshot. Per-point files live in `points/` and are canonical for their point going forward; read `00-INDEX.md` first instead of loading this whole document.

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

## P1. The mandate is one signed, readable object

**Impact:** core. **Invariants touched:** I2, I3, I7.

### 1. Context and root
An agent's authority today is assembled from three operator-authored artifacts - a signed delegation chain, a validation profile, and per-tool mappings - and keeping them consistent is the operator's problem [S]. Intent is therefore not one reviewable object: a reviewer cannot answer "why was this allowed" from the intent alone, a change cannot be simulated as a semantic diff, and recertification has nothing stable to recertify. Root: if authority is not an enforceable object, it defaults to possession. The mandate is the **policy input** of the mandate-envelope-receipt trio; it must be readable by a human, signed by a principal, and compilable into everything the decision point consumes.

### 2. Target behavior
- One versioned, human-readable, signed Mandate per agent expressing: principal, agent identity, environment, purpose, systems, effect classes, budgets and caps, data classifications, prohibitions, approval thresholds and roles, break-glass, expiry and session scope, evidence retention, recertification.
- The mandate compiles deterministically into: delegation chain roots, validation profile, tool classifications, credential policy, approval routes, lifecycle rules.
- Mandates are Git-versioned, shadow-simulated, approved, rolled out, recertified; the version history is hash-chained.
- One source of truth: every compiled artifact element traces to a mandate clause; no unstated default allow.
- *Alternatives rejected:* (a) keep the three artifacts canonical - rejected: drift between them is exactly today's gap; (b) an opaque binary mandate - rejected: signed but unreadable defeats review; (c) runtime config as the mandate - rejected: config is deployment state, not principal intent; (d) a general policy graph (NGAC-style) as the authoring surface - rejected for now: NGAC conformance is deferred, and a graph is not a human-readable mandate. It may become a compiled output later.

### 3. Interfaces and data model
```go
// Mandate is the only source of intent. Compile emits everything the gate consumes.
type Mandate struct {
    SchemaVersion    string          // "agentid-mandate/v1"
    ID               string
    Version          int
    PrevVersionHash  string          // chains versions (MD6)
    Principal        PrincipalRef    // org or human; OIDC-verifiable reference
    AgentID          string
    Environment      string          // "production" | "staging" | ...
    Purpose          string
    Allow            AllowBlock      // systems, effect classes, caps, windows
    Deny             []Clause        // explicit prohibitions
    RequireApproval  []ApprovalRule  // effect/amount -> approver role
    DataClasses      []string
    SessionScope     string
    BreakGlass       *BreakGlassRule
    ApproverRegistry RegistryRef     // pinned by digest in the bundle
    ExpiresAt        time.Time       // REQUIRED; missing = compile error
    RecertifyEvery   Duration
    EvidenceRetention Duration
    Provenance       Provenance      // authored | generated | imported | incident-derived
}
type MandateBundle struct {
    MandateDigest   string
    CompilerVersion string
    RegistryDigests map[string]string
    Delegations     []DelegationRoot
    Profile         ValidationProfile
    Classifications []ToolClassification
    LeasePolicies   []LeasePolicy
    ApprovalRoutes  []ApprovalRoute
    LifecycleRules  []LifecycleRule
    ProvenanceIndex map[string]string // artifact JSON pointer -> mandate JSON pointer
    IssuedAt        time.Time         // EXCLUDED from bundle digest (D6)
    Signatures      []Signature       // EXCLUDED from bundle digest (D6)
}
```
CLI: `agentid mandate init|validate|sign|compile|diff|simulate|apply|recertify`; `agentid compile --explain <artifact-path>` prints the mandate clause(s) that produced an artifact element. Lives in `internal/mandate` (schema + compiler), `internal/policy` (profile), `cmd/agentid` (CLI). Bundle digest: SHA-256 over the canonical unsigned body excluding `issued_at` and signatures (ADR D6) - deliberately different from the receipt body digest, which includes `issued_at` because receipt time is evidentiary.

### 4. Invariants
- **MD1 Single source.** Every enforced artifact element has a provenance pointer into the mandate; a compiler test asserts the index covers every artifact field (no orphan artifacts).
- **MD2 Determinism.** Same mandate + same registry versions ⇒ identical bundle digest (golden vectors; map iteration sorted by id).
- **MD3 No unstated default allow.** An effect class not listed is denied; an unknown effect class is a compile error unless the mandate explicitly routes it to approval.
- **MD4 Signed-only enforcement.** The gate rejects an unsigned bundle, a signature from an untrusted key, or a digest below the configured floor.
- **MD5 Widening is dual-controlled.** The semantic diff is computed over compiled authority; any widening requires mandate-owner + security-approver signatures; requester == approver and missing expiry are compile errors.
- **MD6 History is tamper-evident.** Versions chain by `prev_version_hash`; a version that does not verify against its predecessor is rejected.
- **MD7 Projections narrow.** Every per-harness projection is ⊆ the mandate and carries the mandate digest (conflict C4).

### 5. Failure modes
| Failure | Behavior | Blast radius |
|---|---|---|
| Mandate unparseable / invalid | Compile fails with exact location; the gate keeps the last-good signed bundle | None - nothing new enforces |
| Bundle unavailable at the gate | Fail closed: deny consequential with a receipt (D2) | The agent loses access; no silent allow |
| Stale bundle within TTL | Decide on last-good; staleness metric + alert; past TTL deny | Bounded by TTL |
| Registry reference unresolved | Compile error, never a runtime surprise | None |
| Pinned digest mismatch | Deny | The agent |
| Compromised bundle | Advance the floor past it via a signed exception naming the designated safe bundle; rollback below floor refused | The agent; fleet if root |
| Shadow simulation sees only receipted actions | Unmapped surface produces no receipts; reported as a separate coverage denominator, never merged into verdict rates | Simulation understates exposure - stated |
| Generated draft proposes identities/endpoints | Compile rejects generated approvers, credentials, downstream URLs | None |

### 6. Security and privacy
- **Agent rewrites its mandate:** the mandate repo is outside the agent's trust domain; the gate trusts only signed, digest-pinned bundles; the agent cannot write the gate's config (P8 G2).
- **Prompt-injected draft:** the `generated` provenance label survives into the signed version; drafts propose policy, never identities, credentials or endpoints; a human signs the compiled diff.
- **Approver-registry tampering:** the registry version is pinned in the signed bundle header; a registry change without a mandate change is rejected.
- **Self-approval:** compile error.
- **Privacy:** the mandate holds references (registry ids, credential *names*), never secrets or credential-bearing URLs. It may reveal operational structure, so it is customer-confidential and lives in the customer's Git.
- **Insider:** widening needs two distinct signatures; the signed version chain is the audit trail.

### 7. Acceptance tests
Positive: one mandate compiles to all six artifact groups; the provenance index covers 100% of enforced fields; a widening change produces an artifact diff and requires two distinct signatures; shadow simulation reports would-deny deltas against a receipt window.
Negative controls (each must fail the build/claim):
- **N1** A mandate omitting an effect still denies that effect at runtime (default deny), rather than allowing it.
- **N2** A hand-edited compiled bundle fails the digest pin.
- **N3** Two compiles of the same mandate with shuffled map ordering produce the same digest; a semantically different mandate produces a different one.
- **N4** A generated draft naming an approver identity is rejected at compile.
- **N5** A mandate with no expiry is a compile error, not a warning.

### 8. Rollout slices
- **S1 (unlocks the front door):** mandate schema + validate + sign + provenance index over today's three artifacts; no new enforcement.
- **S2:** deterministic compile + semantic diff + widening classifier.
- **S3:** shadow simulation integration against receipt windows.
- **S4:** pack projections carry the mandate digest and provenance index.
- **S5:** recertification reminders + version chain + KMS-backed mandate signing.

### 9. Today vs target
Today [S]/[P]: `compile` (JSON/YAML-subset mandate + tools registry → loadable bundle), `sign` (dev-file keys), `pack build/verify/apply` with narrowing projections; three-file fragmentation persists for wrapper config; no provenance index; widening dual-sign is designed but not enforced end to end; KMS-backed mandate signing is target. See LIMITATIONS "Mandate compiler MVP", "Mandate signing", "Mandate pack".

### 10. Open questions
- One file per agent, or a repo with includes? *Owner: mandate/compiler. Evidence: first fleet with >10 agents.*
- Is natural-language → draft generation part of the deterministic core or an operator tool? *Owner: product. The core must stay deterministic; a draft is input, never policy.*
- Is there a first-class fleet root mandate, or is fleet policy per-agent mandates plus root budget keys (HLD §4.10)? *Owner: architecture.*
- How is the approver registry governed and rotated (roadmap C4)? *Owner: control-plane.*

---

## P2. Delegation only narrows, provably

**Impact:** core. **Invariants touched:** I2.

### 1. Context and root
If any hop can widen, the root problem returns at every hop: a $2,000 approval becomes $6,000 across three hops, and the principal's intent is no longer an upper bound. Today attenuation tests exist for creation, audience, stage and pack projection, but the full matrix is unproven [P]. Root: authority must be a monotone lattice over every dimension, enforced by construction where possible and by property tests where construction cannot prove it.

### 2. Target behavior
A child delegation is equal or narrower than its parent on **every** dimension: permissions, systems, caps, time windows, data classes, approvers, expiry. The intersection is correct by construction (a single attenuation function over a typed lattice) and by test (property-based over random mandates plus adversarial vectors). No implicit Cartesian-product widening (the action × system lesson); budgets account across hops; time windows intersect.
*Alternatives rejected:* (a) per-dimension ad-hoc checks - rejected: exactly how the action × system bug happened; (b) runtime-only verification without issuance-time attenuation - rejected: the chain could be forged narrower at issue and wider at use; both are required; (c) depth-unlimited chains - rejected for V1: depth cap 3 bounds reconstruction complexity (profile setting).

### 3. Interfaces and data model
```go
type Delegation struct {
    ID         string
    Subject    PrincipalRef      // the human/org authority originates from
    Actor      AgentRef          // this hop's agent
    ParentID   string
    Depth      int
    Constraints Constraints
    IssuerKid  string
    StatusRef  string
    Attestation *Attestation
    IssuedAt, ExpiresAt time.Time
    Signatures []Signature
}
type Constraints struct {
    Permissions  []Permission      // EXACT (action, system) pairs, never separate lists
    Predicates   []TypedPredicate  // eq | in | max | min | window | sum_max | cosign_above
    Budgets      []BudgetRef       // hierarchical keys + caps
    Obligations  []ApprovalObligation
    DataClasses  []string
}
func Attenuate(parent Delegation, child Constraints) (Constraints, error) // lattice meet; unknown dimension = error
```

| Dimension | Narrowing rule (child ⊑ parent) |
|---|---|
| Permissions | set of `(action, system)` **pairs** ⊆ parent's pair set |
| `max` / `sum_max` | child value ≤ parent value |
| `min` | child value ≥ parent value |
| `eq` | equal |
| `in` | child set ⊆ parent set |
| `window` | child interval ⊆ parent interval |
| `cosign_above` | child threshold ≥ parent threshold (more approvals = narrower) |
| Obligations | union (adding an obligation narrows; removing one widens) |
| Data classes | ⊆ |
| Expiry | ≤ min(parent expiry, requested expiry) |
| Depth | ≤ profile cap (V1: 3) |

Budgets use hierarchical keys (`org/team/agent/session`); consuming a child budget reserves on every ancestor atomically in one transaction (P12's consumption store), so the sum across children can never exceed the parent cap.

### 4. Invariants
- **AT1** ∀ chain: `constraints(child) ⊑ constraints(parent)` under the lattice order (meet is the only constructor).
- **AT2** The effective permission set is the intersection over the chain computed as **pairs**.
- **AT3** Total consumption under any subtree ≤ the ancestor cap (reservation ledger invariant).
- **AT4** `expiry(child) ≤ expiry(parent)`; depth ≤ cap.
- **AT5** No dimension is unchecked: a new predicate kind without an attenuation rule fails the build (table is exhaustive by test over the registered kinds).
- **AT6** Unknown attribute type at evaluation ⇒ indeterminate ⇒ block (P3).

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Unknown predicate kind | Attenuation refuses (`unknown_dimension`); issuance blocked |
| Malformed attribute value | Indeterminate at evaluation; block consequential |
| Missing/corrupt parent | Deny; chain verification fails |
| Cycle in parent graph | Rejected at issuance; depth cap is a second bound |
| Budget race between siblings | Atomic reservation; over-budget request denies |
| Integer overflow / unit mismatch | Typed minor-unit arithmetic with overflow checks ⇒ indeterminate ⇒ deny |
| Revoked intermediate hop | Whole descendant chain invalid at next call (status check per hop) |

Blast radius: one chain; root budget keys bound the fleet (HLD §4.10).

### 6. Security and privacy
Threats specific to this point: **cap laundering** across hops (AT3), **type confusion** ("2000" string vs 2000 number, USD vs cents - P3), **approver downgrade** (child swaps a strong obligation for a weaker role - blocked by obligation union), **data-class laundering** (child drops a class - blocked by ⊆), **window extension** (blocked by interval inclusion), **permission cross-product** (blocked by pair semantics). The chain is signed per hop with pinned hop keys; a compromised intermediate hop cannot widen, only narrow or deny. Privacy: constraints may reveal customer policy structure; handled as mandate-class confidential.

### 7. Acceptance tests
Positive: property-based tests over random mandates (generator produces valid chains; the property asserts no child exceeds parent on any dimension); adversarial vectors pass (three-hop budget sum, window widening, data-class widening, approver downgrade, cross-product attempt).
**Negative control:** a deliberately buggy attenuator that intersects action lists and system lists separately (the historical bug) must be **caught** by the property test - i.e. the suite fails against the mutated implementation. This proves the test can detect the class of bug, not just pass.

### 8. Rollout slices
S1: lattice specification + table tests per predicate. S2: property-based generator and mutation-test harness. S3: hierarchical budget reservation in the consumption store. S4: multi-hop integration in the wrapper with blame ids.

### 9. Today vs target
Today [P]: attenuation tested for creation, audience, stage, pack projection; chain verification shipped; budgets exist as predicates; hierarchical atomic budgets are target. HLD §4.10 defines fleet predicates at the root budget key as target.

### 10. Open questions
- Are approval obligations unioned at every hop or resolved per level? (Union is the safe semantics; confirm with the profile.)
- Reservation vs post-hoc accounting for concurrent siblings - reservation is stricter but needs the durable store (P12).
- Is there a unit registry with a fixed set (USD minor units, seconds, bytes), or are units carried per predicate? *Owner: policy/types. Needed before cross-harness packs.*

---

## P3. Typed predicates and budgets are exact

**Impact:** supporting (load-bearing for P2 and P11). **Invariants touched:** I2, I7.

### 1. Context and root
An over-grant from a type or combination bug is silent, not a crash: a string compares equal to a number, cents compare to dollars, a malformed attribute accidentally satisfies a bound. Root: constraint evaluation must be total, typed and three-valued; ambiguity must never resolve to allow.

### 2. Target behavior
Every constraint is typed, evaluated against the envelope, combined deny-overrides. Budgets are consumed atomically. An unknown or unparseable attribute yields **indeterminate** and blocks. No type confusion between string and number, no unit mismatch. *Alternatives rejected:* (a) coercing values to a common type - rejected: coercion is how "500" satisfies 500; (b) boolean evaluation with a default - rejected: defaults are where implicit allows live; (c) float arithmetic for money - rejected: precision.

### 3. Interfaces and data model
```go
type AttributeValue struct { // tagged union, no implicit conversion
    Kind ValueKind // string | int | decimal | bool | time | set
    Unit string    // "USD-minor", "s", "B", ... required for decimal
    // exactly one payload set
}
type EvalResult int // False | True | Indeterminate(reason)
func Eval(p TypedPredicate, env Envelope) EvalResult
// Combine: any False -> Deny; else any Indeterminate -> Deny; else all True -> Allow.
```
Budget store: `Reserve(key, amount, ttl) / Commit(key, token) / Release(key, token)` on the durable consumption store (P12); a budget token is single-use and bound to the envelope digest.

### 4. Invariants
- **T1** Three-valued logic: deny-overrides, and indeterminate denies (never allows).
- **T2** No coercion: a string never satisfies a numeric bound; a value with unit X never compares to unit Y; comparison across kinds is indeterminate.
- **T3** Total ordering is defined per type (time in UTC with a skew policy; decimals in minor units).
- **T4** Budget consumption is idempotent per action nonce and atomic across ancestors.
- **T5** Every predicate kind has a truth table including malformed inputs.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Malformed attribute JSON | Parse error ⇒ indeterminate ⇒ deny |
| Float precision | Decimals in minor units, ints; no float money |
| Timezone / naive time | Normalize UTC; naive time = indeterminate |
| Integer overflow | Checked arithmetic ⇒ indeterminate ⇒ deny |
| Budget store unavailable | Deny consequential (fail closed); reads per mandate policy |
| Budget double-spend race | Atomic reserve; loser denies |

Blast radius: one action; a bad budget key can block a budget subtree until corrected (visible in metrics).

### 6. Security and privacy
Threats: type confusion, unit confusion, overflow, NaN-like values, unicode homoglyph keys, duplicate JSON keys. Answers: strict parsers rejecting duplicate keys, tagged values, unit registry, checked arithmetic. Privacy: attribute values can be sensitive (amounts, ids); receipts store digests/refs, not raw values (P13).

### 7. Acceptance tests
Positive: the full truth table per predicate; a fuzz corpus of malformed values; golden vectors as language-neutral data.
**Negative controls:** a predicate comparing `"500"` (string) to `500` (number) must be indeterminate/deny, not true; `NaN`/`Inf` in a decimal must be rejected; a duplicated JSON key must be rejected, not last-wins.
*Cross-language note:* VISION says "cross-language vectors pass", but the founder directed Go-only (R38). Resolution: vectors are language-neutral **test data** any future implementation can consume; no second-language verifier is claimed today.

### 8. Rollout slices
S1: typed value model + predicate table. S2: fuzz corpus in CI. S3: hierarchical budget reservation on the durable store. S4: vectors published with the receipt/mandate formats for third parties (P20).

### 9. Today vs target
Today [S]/[P]: typed predicates (`eq, in, max, min, window, sum_max, cosign_above`) and budgets ship in the decision core; replay markers/durable stores are separate namespaces; a nil ledger disables replay (LIMITATIONS F2); no published vector suite; Go-only.

### 10. Open questions
- Exact unit registry contents and who governs additions. *Owner: policy/types.*
- Does a budget reservation survive gate restart? (Needs the durable store; ties to P12.)
- Are `window` boundaries half-open, and in which timezone? (Must be pinned in the profile.)

---

## P4. Authority has a lifecycle

**Impact:** supporting (load-bearing for P8's "why bother"). **Invariants touched:** I1, I6.

### 1. Context and root
A credential that outlives its task is standing authority - the root problem in miniature. Root: authority must be structural (expiry), revocable (status), rotating (keys), reviewed (recertification), and interruptible (kill switch, break-glass), with the staleness of each bound declared.
Today: expiry is structural; status-list revocation is partial with opt-in `status_file` live refresh; mandate/profile changes need restart; anchoring is operator-scheduled [P].

### 2. Target behavior
- Structural expiry everywhere (delegations, approvals, leases, sessions).
- Immediate revocation in the defined sense: the next call is denied, bounded by the declared max-age; status lists + short-lived tokens + push where available.
- Key rotation without downtime (overlap window), periodic recertification, break-glass with receipts and review, kill switch per agent and per mandate.
- An offline bundle states the status age it relies on (conflict C2).

### 3. Interfaces and data model
```go
type StatusList struct { Issuer, Version uint64; ValidUntil time.Time; Bitmap []byte; Signature }
type RevocationEntry struct { Subject string; Reason string; EffectiveAt time.Time }
type Lease struct { ID, System string; Scopes []string; IssuedAt time.Time; TTL time.Duration; RevokedAt *time.Time }
type KillSwitch struct { Scope string /* agent:<id>|mandate:<digest>|fleet */; ActivatedAt time.Time; By string }
type BreakGlassGrant struct { ID string; Scope string; Justification string; DualSignatures []Signature; ExpiresAt time.Time; ReviewReceiptID string }
```
Effective revocation-visibility bound = bundle TTL + status max-age + clock skew (HLD target: 15m + 5m + 30s ≈ 20.5m; tunable per mandate). Push is an optimization with the same contract; pull is the floor.

### 4. Invariants
- **L1 Next-call semantics:** every consequential call consults status within max-age, or is denied.
- **L2 No cache extends a revocation beyond the declared bound.**
- **L3 Status versions are monotonic:** an older status list is rejected (rollback resistance).
- **L4 Rotation overlap is tested:** retired keys verify only inside the overlap.
- **L5 Break-glass is explicit, expiring, dual-controlled and post-hoc reviewed** - never a silent fail-open.
- **L6 Kill switch denies all scopes beneath it, with receipts.**

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Status source unavailable | Deny write/spend; reads per mandate policy |
| Status stale beyond max-age | Deny consequential |
| Status list rolled back | Reject (version monotonic) |
| Push missed | Pull fallback; bound still holds |
| Clock skew | Bounded window; anchors make it evident after the fact |
| Kill switch activated | Deny with receipt naming the switch |
| Signer down | No signed receipt can be minted - stated gap (HLD §4.9), target: queue an unsigned decision record |
| Break-glass expired | Deny; review receipt required before closure |

### 6. Security and privacy
Threats: stolen long-lived token, unrevoked departed employee, revocation-list privacy (reveals targets), compromised revocation key, replay of an old status list. Answers: short TTLs, signed status with monotonic versions, privacy-preserving bitmap, status anchored externally, kill switch as a signed control action with receipt. Break-glass is the classic insider hole: dual control + post-hoc review + receipts, and it is never silent.

### 7. Acceptance tests
Positive: revoke mid-session → the next call is denied with a receipt; rotation with overlap keeps verification working; kill switch denies; expired approval denies.
**Negative controls:** with the status store disabled, the gate must deny consequential (not allow); a status token older than max-age must be rejected; a rolled-back status version must be rejected; a break-glass grant without the second signature must be refused.

### 8. Rollout slices
S1: status lookup per call with the declared max-age (wire the existing tokens). S2: mandate/profile hot-reload without restart. S3: kill switch (agent, mandate). S4: push channel. S5: recertification reminders + break-glass review receipts.

### 9. Today vs target
Today [S]/[P]: expiry structural; status-list partial + `status_file` mtime refresh; `MaxStatusAge`/clock skew in the profile where wired; mandate/profile reload requires restart; anchoring operator-scheduled; no combined bound claimed.

### 10. Open questions
- Push vs pull per deployment (owner: control-plane; before roadmap step 7).
- How does the wrapper hot-reload a fetched pack without dropping in-flight decisions? *Owner: gate. Needed before HA.*
- Is the kill switch itself revocable with receipt, and who can activate it? (Dual control for re-enable?)

---

# C. The actors (P5-P7)

## P5. Principal, agent and approver are distinct signed roles

**Impact:** supporting (load-bearing for approval integrity). **Invariants touched:** I3, I4.

### 1. Context and root
If the agent can speak as its principal, nothing downstream matters: the gate would be validating the agent's claim about who it acts for. Root: three identities exist with different evidence - the principal (a human or org), the agent (a workload), the approver (a human authorized for a class of action) - and the agent must be structurally unable to assert two of them.
Today: subject/actor types are carried in delegations and receipts, and OIDC operator identity for approvals shipped; the approver identity inside the signed approval is target (HLD §9).

### 2. Target behavior
- Principal identity from an OIDC-verified assertion (human or org), referenced in the mandate, never asserted per call by the agent.
- Agent identity from workload attestation (P6), bound at session creation.
- Approver identity from a human authorization assertion plus a key signature over the approval, checked against the mandate's approver registry (role-scoped).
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

## P6. Agent identity is attested, not declared

**Impact:** supporting. **Invariants touched:** I3.

### 1. Context and root
A name in a config file is not an identity; a prompt-injected agent must not be able to claim to be a different agent. Root: the decision point must verify a cryptographic statement about *what workload* is calling, produced by an attestor outside the agent, at decision time.
Today: a dev attestor exists and is explicitly not for production [S]; the optional SPIRE module is a separate cgo module; the agent-identity repo reports a SPIFFE ID verifier shipped [S].

### 2. Target behavior
- Workload attestation (SPIFFE-style, mTLS, or a signed software attestation) is verified when a session is bound; dev attestors are impossible in production (same mechanism class as the existing production rejection of `*DevSigner`).
- The attestation evidence digest is bound into the receipt, so a decision is attributable to a specific attested workload, not a name.
- The attestor's trust domain is allowlisted (no cross-domain impersonation).

### 3. Interfaces and data model
```go
type Attestation struct { Method string /* spire | mtls | sw-attest | dev */; TrustDomain string; EvidenceDigest string; VerifiedAt time.Time; ExpiresAt time.Time }
type Attestor interface { Verify(ctx Context, evidence Evidence) (Attestation, error) }
// Gate config: attestor(kind), trust_domain_allowlist, max_attestation_age.
```

### 4. Invariants
- **WA1** Production mode rejects dev attestors at startup.
- **WA2** Attestation is verified at decision time (or within a declared max age), never trusted from the payload.
- **WA3** `attestation_digest` is in the signed receipt and bound to the session.
- **WA4** The agent cannot choose its attestor or trust domain.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Attestor unavailable | No session; deny (fail closed) |
| Attestation stale | Re-verify; deny if not |
| Wrong trust domain | Deny |
| Attestation replay | Bound to session nonce and short expiry |
| Dev attestor in production | Process refuses to start |

### 6. Security and privacy
Threats: impersonation, attestation replay, downgrade to dev, compromised attestor. Answers: startup rejection, short-lived attestations, allowlisted domains, and receipts that record the digest. Privacy: attestation evidence is a digest in the receipt, not raw evidence.

### 7. Acceptance tests
Positive: a valid attestation verifies, and the receipt carries its digest.
**Negative controls:** production with a dev attestor refuses to start; a receipt whose attestation digest does not match the session fails verification; an undeclared trust domain is rejected; a replayed attestation from another session is rejected.

### 8. Rollout slices
S1: attestor interface + dev attestor rejection in production. S2: mTLS attestation (works with existing deployments). S3: SPIFFE/SPIRE integration via the optional module. S4: cloud workload identity attestor.

### 9. Today vs target
Today [S]/[P]: dev attestor only, explicitly not for production; SPIRE is an optional separate cgo module; no production attestor is the default. Target: one production attestor as default, digest in receipts.

### 10. Open questions
- Which production attestor is the default (SPIRE optional, mTLS, cloud workload identity)? *Owner: platform. Load-bearing: adoption friction vs identity strength.*
- Per-session or per-call attestation? (Session binding with a short max age is the working assumption.)
- Can the harness host provide attestation where the agent cannot tamper with it? *Owner: architecture.*

---

## P7. Approval is bound, single-use and contextual

**Impact:** supporting (load-bearing for I4). **Invariants touched:** I4, I2.

### 1. Context and root
Consent to a description is not consent to an action: a chat message "approved: buy $50k ads" is neither bound nor attributable. Root: the approver must consent to the exact action digest, once, with context derived from the action, through a channel that does not share the agent's trust domain.
Today [S]/[P]: a durable file-backed workflow (`approval_dir`), authenticated HTTP review endpoints on `mcp-serve`, Slack paging and interactive buttons (signed callbacks), HMAC ticket callbacks, OIDC operator identity; requests are in-memory unless the durable store is configured; trusted-approver checking is opt-in; approver identity inside the signed approval is target.

### 2. Target behavior
- An ApprovalRequest carries: envelope digest, mandate head, chain head, effect summary, amount, resource, reason, approver role, threshold hit, expiry, nonce.
- Delivery in the approver's existing channel (Slack, ticket, IdP); the decision returns as a signed Approval bound to the digest.
- Single-use consumption; expiry in minutes; dual approval above thresholds; break-glass explicit and dual-controlled; the request context is derived from the envelope, with any agent-supplied text clearly labeled and sanitized.
- *Alternative rejected:* channel-message-as-approval (a Slack "approved" string) - rejected: forgeable and unbound.

### 3. Interfaces and data model
```go
type ApprovalRequest struct {
    ID string; EnvelopeDigest string; MandateHead string; ChainHead string
    Action, System, Resource string; Amount AttributeValue
    ReasonCode string; ReasonText string // agent text: labeled untrusted
    ApproverRole string; ThresholdHit string; Nonce string
    CreatedAt, ExpiresAt time.Time
}
type ApprovalDecision struct { // P5 Approval extended
    RequestID, EnvelopeDigest, MandateHead string
    Approver ApproverRef; Decision Decision // approve | reject
    ChannelRef string // slack ts, ticket id, oidc sub
    SignedAt, ExpiresAt time.Time; Signature Signature
}
```

### 4. Invariants
- **AP1 Binding:** an approval authorizes only the exact `(envelope_digest, mandate_head)` pair.
- **AP2 Single-use:** at most one execution per approval (atomic consumption, P12).
- **AP3 Expiry:** an expired approval denies.
- **AP4 Role:** the approver must hold the role the mandate requires for that effect/amount.
- **AP5 Dual control:** above thresholds, two distinct approvers with distinct keys.
- **AP6 Context integrity:** displayed facts are envelope-derived; agent prose is marked untrusted and never authoritative.
- **AP7 Rejection is recorded** with a receipt, not silently dropped.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Approval service down | Threshold actions deny; in-mandate routine unaffected |
| Channel compromised | Signed approval + nonce + registry binding still required |
| Approval replayed on another action | Digest mismatch ⇒ deny |
| Approval for an older mandate version | Mandate head mismatch ⇒ deny |
| Approver key revoked | Status list rejects |
| Expiry crossed during handling | Deny; a new request is required |
| Agent floods requests (fatigue) | Mandate budgets + paging-rate metrics; one open request per action class |

### 6. Security and privacy
Threats: forged chat approval, prompt injection inside the approval context (the agent writes the reason text), approver phishing, key theft, nonce leakage, rubber-stamping. Answers: digest binding, envelope-derived display, nonce in the request but not the approval decision alone, signed decisions, dual control, paging-rate metrics, and the explicit rule that if humans rubber-stamp, the **mandate** gets tightened, not the humans. Privacy: approval context contains action details; the receipt records the approval digest and approver reference, not full context.

### 7. Acceptance tests
Positive: a full request → channel → signed approval → single execution path.
**Negative controls:** replaying the approval on a different action fails; an expired approval fails; an unauthorized approver fails; one approval cannot authorize two executions (parallel N=2 test); an approval bound to a different mandate head fails; a decision signed by the agent's key fails.

### 8. Rollout slices
S1: durable request persistence (already partial) + single-use in the durable store. S2: envelope-derived context + untrusted-text labeling. S3: approver identity inside the signed approval + registry check. S4: dual control + break-glass review. S5: ticket/IdP transports.

### 9. Today vs target
Today [S]/[P]: see §1. Target: all of AP1-AP7, with the trusted-approver registry production-wired and approver-key revocation.

### 10. Open questions
- Which channel is the reference transport (Slack is shipped, ticket/IdP target)? *Owner: approvals.*
- How is dual control displayed without becoming an approval UI (conflict C3)?
- Is approval delegation (an approver handing off) in scope, and how is it signed? *Owner: product.*
- What is the paging-rate alert threshold (HLD has the metric, no number)? *Owner: operator, from pilot data.*

---

# D. Enforcement (P8-P12)

## P8. There is exactly one path

**Impact:** core. **Invariants touched:** I1, I3.

### 1. Context and root
A gate the agent can go around is advisory on that path. The agent's authority today is its credential; if the agent holds any usable downstream credential - in its environment, files, inherited file descriptors, cloud metadata identity, another harness config - then the decision point is optional and the receipt proves only what happened to pass through it. Root: enforcement must live outside the agent process, and the agent must have no route to the effect except through it. This is the point where the product's claim is strongest or weakest, so it must be stated as a measured property, not a slogan.

### 2. Target behavior
Define, for each effect path, a **coverage predicate**:

> `Covered(p) := Custody(p) ∧ NoAlternateCredential(p) ∧ GateOnPath(p) ∧ ConfigIntegrity(p)`

- **Custody:** the only usable credential for the downstream is held by the broker (P9).
- **NoAlternateCredential:** the agent process cannot obtain an equivalent credential (environment, files, metadata endpoint, inherited fd, sibling harness config).
- **GateOnPath:** every agent request to the downstream passes the decision point (the broker executes, or issues the only usable lease), or the downstream is unreachable except through the broker.
- **ConfigIntegrity:** the agent cannot modify the gate binary, config, keys, or its own harness wiring; the gate verifies its effective config digest at startup.

Because `NoAlternateCredential` and `GateOnPath` (network part) are properties of the *deployment host*, the design defines **non-bypassability grades** and forbids claiming a grade the deployment has not demonstrated:

| Grade | Mechanism | Who guarantees it |
|---|---|---|
| **G1 Custody** | Broker holds the downstream credential; the configured secret names are absent from the agent environment; the agent never receives the secret | agentid core (mechanical) |
| **G2 + Scrub & config integrity** | Child process gets a cleaned environment; gate binary/config/keys are owned outside the agent's OS user; config digest pinned; reserved authority fields stripped | agentid core (mechanical) |
| **G3 + Egress allowlist** | The agent can reach only the broker (network policy or forward proxy); even an unknown credential is unusable | Deployment evidence |
| **G4 + OS confinement** | The agent runs under a separate user/namespace with no raw network; host inspection proves no alternate credential | Deployment evidence |

**No deployment is claimed at any grade today.** The table states who can guarantee each property once built; the mechanical parts of G1-G2 are the first rollout slices, and a grade is reported only from a generated coverage report, never inferred.

The design claims **I1 at the grade proven**, and the coverage report prints the grade. Unwired paths are defects: `agentid doctor coverage` enumerates harness descriptors (from the import matrix), tools per server, registrations, and downstream systems, and prints every consequential tool on an unbrokered path as `UNCOVERED` with an owner - never as a caveat in fine print.
*Alternatives rejected:* (a) claiming global non-bypassability because credentials are brokered - rejected: custody alone does not remove an environment copy or a direct network route; (b) in-agent hooks as the enforcement point - rejected: same trust domain (the manifesto's anti-pattern 1); (c) per-tool proxies only - rejected: wiring explosion (HLD D1).

### 3. Interfaces and data model
```go
type CoverageReport struct {
    Grade          string          // "G2" | "G3" | ...
    Paths          []PathCoverage  // one per (harness, tool, downstream)
    Uncovered      []UncoveredPath // defect entries with owner
    Excluded       []ExcludedPath  // with reason (non-consequential, out of scope)
    GeneratedAt    time.Time
    EvidenceDigest string          // inspection artifact digest, not a claim
}
type PathCoverage struct {
    Harness, Tool, System string
    Custody, Scrubbed, GateOnPath, ConfigPinned bool
    Grade string
}
// Gate startup refuses when: config/binary writable by the agent's user, digest mismatch,
// a configured credential name is present in the child env, or production uses a dev signer/attestor.
```

### 4. Invariants
- **NB1** No consequential effect without passing the decision point **on a covered path**.
- **NB2** The agent process holds no downstream secret: an environment/file-descriptor inspection test finds none of the configured secret material.
- **NB3** The agent cannot write the gate's config, binary, or keys; the gate refuses to start if they are writable by the agent's user.
- **NB4** Every configured consequential tool appears in the coverage report as covered (with grade) or uncovered (with owner); the report is generated, not hand-written.
- **NB5** A shadow trial never applies to an uncovered path and never to an irreversible effect class (conflict C1).
- **NB6** The gate's own effective config digest is recorded in the startup receipt (or log) and in each receipt's policy digest; a config change is visible.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Gate/broker down | The agent loses access by construction - no ambient fallback exists (at G2+); at G1, stated |
| Agent finds an alternate credential | The coverage check should have caught it: this is a G-grade failure; report it, do not claim I1 |
| Agent rewrites config | Gate refuses to start (writable-by-agent check) or digest mismatch denies |
| Harness has no spawn surface to bind a session | Listed as an uncovered path; tools there cannot be bound (HLD §4.14 open question) |
| Hook binary absent | The harness proceeds under its own permissions - stated gap; target: the harness config must fail closed or the path is uncovered |
| Egress not enforced | Grade stays G2; reported, never inferred upward |
| Prompt-injected agent tries to disable the gate | It cannot reach the config/keys; the attempt is recorded as a denial |
Blast radius: one host/agent at G1-G2; a compromised broker is P19's problem (live leases only).

### 6. Security and privacy
Threats: prompt injection (primary), compromised agent runtime, credential exfiltration, config tampering, downgrade to a weaker harness. Answers: external decision point, custody, environment scrub, config ownership + digest pin, reserved-key stripping, and a red-team acceptance test. Privacy: coverage reports contain harness/tool names and owners - internal operational data, not customer content; they must not embed secrets or downstream URLs with credentials.

### 7. Acceptance tests
Positive: in a deployment at G2, a red-team agent that tries to disable, bypass or rewrite the gate cannot reach downstream; an environment inspection shows no usable downstream secret in the agent process.
**Negative controls:**
- **NC1** A deployment with an extra copy of the downstream credential in the agent environment must be **reported uncovered/grade-failed** by the coverage check - the check must detect it, not pass it.
- **NC2** An agent-writable gate config must make the gate refuse to start.
- **NC3** With egress enforced, a direct connection from the agent to the downstream must fail; without egress enforcement, the report must say G2, not G3.
- **NC4** An unmapped consequential tool must appear as `UNCOVERED`, not silently absent from the report.

### 8. Rollout slices
- **S1:** environment scrub of child processes + reserved-key stripping (small, mechanical).
- **S2:** gate config/binary ownership check + config digest pinning + startup refusal.
- **S3:** `doctor coverage` report (from the shipped import matrix and registrations).
- **S4:** broker-executes path for static-key downstreams (no credential injection into the child at all).
- **S5:** egress allowlist deployment guidance + example; G3 evidence template.
- **S6:** OS confinement guidance (systemd sandboxing, containers, separate users) for G4.

### 9. Today vs target
Today [P]: routed MCP paths only; unwired paths uncovered. The `wrap` child inherits the parent environment by default (HLD §4.14 caveat); the hook surface is mapped-or-deny by default with `allow_unmapped` as a legacy opt-in (LIMITATIONS 2026-12-12); an absent hook binary lets the harness proceed under its own permissions. `doctor` reports wiring (tools/stages/downstreams, credential-env presence by name only), but no coverage-grade report exists.

### 10. Open questions
- How far can egress enforcement go in typical customer deployments, and is a forward proxy acceptable? *Owner: platform.*
- Can the harness host also host the broker (the strong boundary) in every target harness? *Owner: architecture; the HLD's gateway-default (D12) assumes yes.*
- What is the evidence format for G3/G4 (inspection artifact + digest) that an auditor can re-run? *Owner: security.*
- On hosts without OS-level confinement, is G2 enough to claim I1? *This design says: claim I1 at G2 only for paths where the inspected environment shows no alternate credential, and say so.*

---

## P9. Credentials are brokered just in time

**Impact:** core. **Invariants touched:** I5.

### 1. Context and root
Custody is what makes bypass useless: if the agent never holds the downstream credential, going around the gate buys nothing. Root: the credential must exist only inside the broker, only for the action that was allowed, only for a short time, and must be revocable.
Today [S]/[P]: wrapper-held static secrets on routed paths; an opt-in lease broker (`"broker": true`) issues per-call scoped leases (1m TTL) and session-scoped leases (5m, per-action scope checks) resolved through a shipped provider ladder (env/file/command/chain/Vault KVv2/AWS Secrets Manager/GCP Secret Manager); `broker_dir` persists lease metadata, never secrets.

### 2. Target behavior
- The broker holds every downstream credential (vault/KMS references). On allow it either (a) executes the downstream call itself, or (b) issues a short-lived, narrowly scoped lease.
- The agent never sees the secret, in any form, on any path.
- Static-key-only downstreams: the broker holds the key and injects it at call time; the broker's decision is the only scope enforcement, and the design says so instead of pretending the downstream enforces scope.
- Leases are revocable (lease id and system kill), auditable, bound to the envelope or session, and never outlive the mandate's session scope.
- *Alternatives rejected:* (a) handing the agent a scoped token - rejected on static-key downstreams and weaker on all; (b) per-tool credential copies - rejected: sprawl; (c) trusting the downstream to enforce scope - rejected: most cannot.

### 3. Interfaces and data model
```go
type SecretProvider interface { Resolve(ctx Context, name string) (Secret, error) } // env|file|command|vault|aws|gcp|chain
type CredentialCapability struct { System string; Supports []string /* scoped_token, oauth_exchange, static_key */; MinTTL, MaxTTL time.Duration }
type Lease struct { ID, System string; Scopes []string; TTL time.Duration; Binding Binding /* envelope digest | session id */; IssuedAt time.Time; RevokedAt *time.Time }
type LeaseManager interface {
    Issue(ctx Context, subject AgentRef, action Permission, scopes []string, ttl time.Duration) (Lease, error) // only after Allow
    Revoke(leaseID string) error
    RevokeSystem(system string) error
}
type Executor interface { Execute(ctx Context, env Envelope, lease Lease) (DownstreamResult, error) }
```
The preferred shape is `Executor`: the broker makes the call and the agent never touches the credential or the downstream socket. Lease-injection is the fallback for tools the agent must call directly.

### 4. Invariants
- **Q1** A credential exists only after an allow: no lease is issued, and no downstream connection is made, for a deny.
- **Q2** The agent process never receives the secret (test: inspect env, files, fds; the broker logs redact).
- **Q3** Lease scopes ⊆ the envelope's authorized permission; a lease for action A cannot execute action B.
- **Q4** Lease TTL ≤ min(mandate session scope, downstream max TTL); revocation stops the next call bounded by TTL.
- **Q5** Static-key downstreams never hand the key to the agent.
- **Q6** Every lease issue/revoke is receipted or logged into the evidence plane with the envelope digest.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Provider/vault down | Deny consequential |
| Lease issuance fails after allow | Return `not_executed`; no downstream call |
| Downstream rejects the scoped token | Declared per-system fallback policy; **never silently broaden** to a static key |
| Broker restart | Leases re-resolve via provider; metadata persists if `broker_dir`; secrets never persisted |
| Revocation propagation lag | Bounded by lease TTL; status list for tokens |
| Lease leak | TTL bound + system revocation |
| Downstream only accepts static key | Broker injects; scope enforced by broker only (stated) |

### 6. Security and privacy
Threats: credential exfiltration from the agent, confused deputy (reusing a lease for another action), secret leakage into logs/receipts/argv, memory scraping, provider compromise. Answers: no secret in the agent at all (executor shape), per-action scope checks, redaction, env-only secret sources, KMS/HSM for high-value keys, short TTLs. Privacy: secrets are never written to evidence; receipts carry a lease id/digest.

### 7. Acceptance tests
Positive: a compromised agent cannot exfiltrate the credential it never had (it inspects its environment, files and fds and finds nothing); a lease is issued after an allow and the call succeeds.
**Negative controls:** a denied call issues no lease and opens no downstream connection (assert on the mock downstream's connection count); a lease for action A cannot execute action B; a config with the same static key also present in the agent env must be refused or reported uncovered (ties to P8 NC1); a broker log containing the secret value must fail a redaction test.

### 8. Rollout slices
S1: executor path for one static-key HTTP downstream. S2: lease issue after allow with the durable consumption store. S3: per-action scope checks on session leases. S4: OAuth token-exchange (RFC 8693) leases. S5: sender-constrained leases (DPoP/mTLS) where downstreams support it.

### 9. Today vs target
Today [S]/[P]: see §1. Target: executor-first, leases always revocable, scope-bound, and the agent never touching the downstream.

### 10. Open questions
- Lease granularity per-call vs per-session (HLD open question; default per-call). *Owner: broker.*
- Does the broker act as an OAuth token-exchange endpoint (RFC 8693) or only as a secret holder? *Owner: broker/standards.*
- How is "the downstream actually enforced the scope" verified when it cannot? (Answer today: it cannot; broker-side only.)
- Are leases sender-constrained (DPoP/mTLS) in V1 or later? *Owner: broker.*

---

## P10. The envelope is canonical and the executed action is the decided action

**Impact:** core. **Invariants touched:** I1, I4, I6.

### 1. Context and root
A decision on a different action than the one that runs is theatre: the agent could get an approval for a benign argument set and execute a harmful one (TOCTOU), or the canonicalization could differ between decide and execute so the digest binds nothing. Root: one canonical, typed representation must be the unit of decision, approval, receipt and execution.
Today [S]/[P]: the wrapper builds the canonical action from operator mapping and agent arguments cannot override authority fields; schema/manifest drift is checked; full `envelope_digest` recompute from a retained original envelope is a hard blocker (LIMITATIONS).

### 2. Target behavior
- Deterministic typed serialization with a stable digest; operator-owned fields override anything agent-supplied.
- Tool and schema version pinned in the envelope.
- No TOCTOU: the executor receives the same immutable envelope object that was decided on; the downstream request is derived from the envelope by broker code, never re-encoded from agent input.
- Reserved authority keys in agent input are ignored and flagged.
- *Alternatives rejected:* (a) hashing the agent's raw JSON - rejected: key order/float/unicode ambiguity; (b) re-parsing agent input at execution - rejected: TOCTOU.

### 3. Interfaces and data model
```go
type Envelope struct {
    Action     string
    System     string
    Resource   Resource   // {Type, ID}
    Attributes map[string]AttributeValue // typed (P3)
    Actor      AgentRef   // from session (P5)
    DelegationID string
    Nonce      string
    Stage      string
    Provenance []string
    ToolSchemaDigest, ToolManifestDigest string
    PolicyDigest string
    Digest     string // SHA-256 over canonical form excluding Digest
}
func Canonicalize(e Envelope) ([]byte, error) // RFC 8785 JCS-style; duplicate keys rejected; numbers typed
func Digest(e Envelope) string
```
Reserved keys stripped from agent input: `system, action, resource, delegation_id, actor, principal, approver, caps, stage, nonce, policy_digest, tool_schema_digest`. Agent arguments live under `args`.

### 4. Invariants
- **E1 Canonical determinism:** canonicalize ∘ parse ∘ canonicalize is idempotent; map order and equivalent encodings converge.
- **E2 Reserved-key dominance:** agent input can never set a reserved field.
- **E3 Digest stability:** the digest depends only on canonical content; no timestamps or random fields inside the digested body.
- **E4 Executed = decided:** the digest recorded for execution equals the digest decided; a mutation between decide and execute aborts with `not_executed`.
- **E5 Schema pin:** a tool schema/manifest change between decision and execution blocks.
- **E6 Approval binding:** the approval binds the same envelope digest (P7 AP1).

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Duplicate JSON keys / NaN / unicode ambiguity | Strict parser rejects ⇒ deny |
| Agent injects authority field | Ignored + flagged in receipt |
| Schema drift after approval | Block, `not_executed` |
| Downstream payload differs from envelope | Broker derives payload only from the envelope; a test asserts field equality |
| Envelope mutated between decide and execute | Digest mismatch ⇒ abort |
| Nonce replay | Consumed (P12) |

### 6. Security and privacy
Threats: TOCTOU, parameter smuggling, canonicalization collisions, authority-field injection, schema-confusion. Answers: immutable envelope, single derivation path, strict canonicalization, pinned schema digests, reserved keys. Privacy: attributes may hold sensitive arguments; receipts carry the digest plus refs, and redacted summaries - never raw payloads.

### 7. Acceptance tests
Positive: golden vectors for canonical forms; property test `digest(parse(canonical(e))) == digest(e)` over random envelopes; the downstream mock receives exactly the fields derived from the envelope.
**Negative controls:** flipping one byte in the execution copy must cause an abort (the test harness mutates the copy); an agent-supplied `system` field must be ignored (the executed system remains the mapped one); a schema change between decide and execute must block; two envelopes differing only in attribute type (`500` vs `"500"`) must have different digests.

### 8. Rollout slices
S1: reserved-key stripping + flagged receipt field. S2: canonicalization + golden vectors + idempotence property test. S3: retain the original envelope (privacy-reviewed) so `envelope_digest` recompute closes the S2-04 blocker. S4: schema pin check between decide and execute. S5: downstream payload derivation equality test.

### 9. Today vs target
Today [S]/[P]: operator mapping wins over agent fields; schema/manifest drift appends `not_executed` and blocks; the receipt's `envelope_digest` presence/length is checked but full recompute is a hard blocker (the original envelope is not retained).

### 10. Open questions
- Which canonical form is the contract (JCS vs a custom typed form), and does changing it fork verification (a one-way door like D6)? *Owner: evidence/formats.*
- How is the original envelope retained for recompute without storing sensitive raw payloads (refs + digest vs encrypted body)? *Owner: evidence.*
- How is the tool schema pinned across MCP protocol-version negotiation? *Owner: MCP adapter.*

---

## P11. Decision semantics are explicit and explainable

**Impact:** core. **Invariants touched:** I7.

### 1. Context and root
An implicit allow is a bug with good manners. If the decision function can return "allowed" because no rule matched, the policy surface has a hole the size of everything unmentioned. Root: the decision must be total, deny-by-default, deny-overriding, deterministic, and every verdict must carry a reason a human and a machine can read.
Today [S]/[P]: shipped on routed paths - deny-overrides combining, typed predicates, stage ceilings, provenance, unknown-tool rejection on MCP, mapped-or-deny hooks by default.

### 2. Target behavior
```go
type Verdict struct {
    Decision Decision // Allow | Deny | ApprovalRequired | Indeterminate -> rendered as Deny
    Reason   ReasonCode
    Obligations []Obligation
    Evidence EvidenceRef // policy digest, chain head, predicate results digest
    Explanation string  // human-readable, generated from the evaluated facts
}
```
- Deny overrides allow; stage ceilings; provenance taint; unknown consequential capability ⇒ approval or denial; every verdict has a stable reason code and a human explanation.
- Same inputs, same verdict (pure function over envelope, bundle, status, approvals, replay state).
- Every reason code has a test and is documented; a decision is re-derivable from the receipt's evidence refs.

### 3. Interfaces and data model
`func Decide(env Envelope, bundle MandateBundle, status StatusView, approvals ApprovalView, replay ReplayView, now time.Time) Verdict` - pure except `now` injected. Renderer: `agentid explain <receipt_id>` reconstructs the explanation from the receipt + bundle + recorded predicate results.
Reason-code catalog (illustrative, versioned): `allowed`, `denied_explicit`, `denied_no_matching_permission`, `denied_stage_ceiling`, `denied_provenance`, `denied_expired`, `denied_revoked`, `denied_unknown_tool`, `denied_policy_unavailable`, `denied_indeterminate`, `approval_required`, `approval_expired`, `approval_mismatch`, `replay_rejected`, `budget_exceeded`, `drift_blocked`.

### 4. Invariants
- **X1** Default deny: no permission match ⇒ deny.
- **X2** Deny overrides allow, including over approval-required.
- **X3** Indeterminate ⇒ deny (never allow).
- **X4** Stage ceiling: requested stage ≤ mandate stage ceiling.
- **X5** Every reason code has a test; no unreachable or untested branch.
- **X6** Determinism: same inputs ⇒ same verdict (golden tests, with `now` fixed).
- **X7** Every verdict, allow or deny, is receipted with its reason.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Policy bundle missing/unparseable | Deny with `denied_policy_unavailable`, receipted (MCP path shipped) |
| Unknown tool | Deny `denied_unknown_tool` |
| Malformed predicate/attribute | Deny `denied_indeterminate` |
| Approval needed but absent | `approval_required` (not allow) |
| Shadow verdict | Recorded as a verdict; can never be recorded as `allow` in enforce mode |
| Clock skew | Injected `now` policy; expired-by-clock approvals deny |

### 6. Security and privacy
Threats: implicit allow, allow-after-deny ordering bug, reason-code confusion that lets a client treat `approval_required` as allowed, explanation leaking policy internals to the agent. Answers: single decision function with deny-overrides, exhaustive branch tests, client contract where only `allow` permits execution, and explanations stored in the receipt for humans, not returned verbatim to the agent (the agent gets a coarse reason).

### 7. Acceptance tests
Positive: every branch of the decision function has a test; a recorded decision re-derives to the same verdict from its evidence.
**Negative controls:** an empty mandate denies; a rule that matches nothing denies; a deny plus an allow for the same action denies; an `approval_required` verdict must not result in downstream execution; a shadow verdict must never be persisted as `allow`.

### 8. Rollout slices
S1: reason-code catalog + branch tests. S2: `agentid explain` from receipts. S3: client contract enforcement (only allow executes) across all entrypoints. S4: re-derivation in the offline verifier (P14).

### 9. Today vs target
Today [S]/[P]: deny-overrides documented (`reference/policy-combining.md`), stage ceilings and provenance in the wrapper, unknown-tool deny on MCP, hook mapped-or-deny. Target: complete reason catalog, explain command, re-derivation.

### 10. Open questions
- Is the reason code part of the signed receipt contract (versioned enum) or free text? (Versioned enum is the design's answer; confirm.)
- How much explanation is stored vs recomputed from the bundle? (Computed is smaller but needs the bundle; stored is self-contained.)
- Does the agent see the reason code at all, or only a coarse deny? (Leakage trade-off.)

---

## P12. Concurrency, replay and crashes are safe

**Impact:** core. **Invariants touched:** I1, I4, I6.

### 1. Context and root
An authorization that can be spent twice is not an authorization. Parallel tool calls, retries, and crashes are the three ways one approval becomes two executions or one execution becomes a false receipt. Root: consumption of approvals, nonces and budgets must be atomic and durable before the effect, and a crash must leave a truthful state - `not_executed` or explicit `unknown` - never a silent success.
Today [P]: `ConsumeApproval` is atomic under a mutex in memory; optional durable file markers (`O_EXCL`) and a separate SQLite approval store ship; a nil ledger disables replay protection; MCP serializes the `Act` receipt append; the downstream call is outside the lock; no `unknown` outcome status ships; not exactly-once (stated everywhere).

### 2. Target behavior
- Atomic consumption of approval ids, nonces and budget tokens in a durable store, before the downstream effect.
- No double-spend under parallel requests; idempotent retries (same nonce ⇒ same outcome, never a second effect).
- Crash consistency: write intent (`allowed_pending` receipt) → consume → execute → append result. A crash after consume but before execute yields `not_executed` or `unknown`; a crash after execute but before the result append yields `unknown`, never `succeeded`.
- `unknown` is a first-class outcome for reconciliation, not a retry instruction.
- At-most-once for the **authorization** side is claimed; exactly-once downstream is not (DDIA; HLD D9).

### 3. Interfaces and data model
```go
type ConsumptionStore interface {
    Reserve(key string, ttl time.Duration) (token string, ok bool, err error) // atomic
    Commit(token string) error
    Release(token string) error
}
// Keys: "nonce:<n>", "approval:<id>:<envelope_digest>", "budget:<key>:<window>"
type IntentRecord struct { ReceiptID string; EnvelopeDigest string; Consumed []string; StartedAt time.Time }
// Recovery: intents without results -> outcome unknown (never succeeded, never auto-retried).
```
Backends: file `O_EXCL` + fsync (single host, shipped), SQLite WAL (shipped for approvals), target: a network-safe atomic store for HA (single-writer per fleet or a CAS store).

### 4. Invariants
- **K1** N parallel requests with one approval execute exactly one downstream call.
- **K2** Consumption is atomic: a reserve either succeeds once or fails; a store that returns ok twice for the same key violates the contract.
- **K3** A crash yields a truthful receipt: `not_executed` or `unknown`, never `succeeded` without an executed downstream record.
- **K4** Retry with the same nonce is idempotent: same outcome or `unknown`; never a second effect.
- **K5** Budget reserve/commit is atomic across ancestors (P2 AT3).

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Store unavailable | Deny consequential (fail closed) |
| Crash between consume and execute | `not_executed` (no downstream call) on recovery |
| Crash between execute and result append | `unknown` + reconciliation flag (never succeeded) |
| Crash during result append | Chain gap detectable; receipt repaired or marked unknown |
| Concurrent append | Serialized per fleet; no forked chain |
| Downstream timeout | `unknown`; no auto-retry |
| Nil/disabled store | Not permitted for consequential in production (design rule) |

### 6. Security and privacy
Threats: replay, race, crash-to-skip-receipt, ledger tamper, double-spend. Answers: durable atomic consumption, intent/result separation, chain append-only, `unknown` honesty. Privacy: the intent record holds digests, not payloads.

### 7. Acceptance tests
Positive: N=16 parallel requests, one approval ⇒ exactly one downstream call counted at the mock downstream; after kill -9 mid-flight, restart shows a receipt with `unknown` or `not_executed`, never `succeeded`; a retried identical request returns the same outcome without a second downstream call.
**Negative controls:** run the same suite against a deliberately non-atomic store (returns ok twice) - the contract test must **fail**; a crash simulated between execute and append must produce `unknown`, and a test asserting `succeeded` there must fail.

### 8. Rollout slices
S1: `unknown` outcome status + reconciliation report. S2: durable consumption for approvals/nonces/budgets in the shipped stores. S3: intent/result write-ahead with crash recovery. S4: HA-safe network store (single-writer or CAS). S5: fault-injection suite (kill -9 matrix) in CI.

### 9. Today vs target
Today [S]/[P]: in-memory mutex serialization; optional durable markers; SQLite approval store; nil ledger disables replay; no `unknown`; S2-03 result receipts partial; not exactly-once; no crash-absolute guarantee (LIMITATIONS F2, S2-03, S2-11).

### 10. Open questions
- Which HA-safe store is the target (CAS KV, Postgres advisory locks, single-writer log)? *Owner: gate/persistence; needed before HA.*
- How is `unknown` reconciled with the downstream's own records (P13's `agentid_mismatch`)? *Owner: evidence.*
- Is a nil ledger ever allowed in production for reads only? (Design says no for consequential.)

---

# E. Evidence (P13-P15)

## P13. The receipt is the decision record

**Impact:** core. **Invariants touched:** I6.

### 1. Context and root
The missing object in agent security is not a log line - it is **the decision**: who allowed what, for this exact action, under which policy, with which approval, provable later. Logs are produced by the actor, mutable, and record the account rather than the authority. Root: the enforcement point must emit a signed, hash-chained record of each decision that binds every input a third party needs to re-check it, and carries references rather than sensitive payloads.
Today [P]: signed hash-chained receipts with ES256 + ML-DSA-65 ship, plus offline bundles; several bound fields are missing or partial (approval fields, `envelope_digest` recompute, downstream reconciliation), per LIMITATIONS S2-03/S2-04.

### 2. Target behavior
- Every verdict, allow **and** deny, produces one receipt.
- The record binds: actor (agent + attestation digest), principal reference, delegation id and chain head, mandate/policy version digest, envelope digest, approval reference and digest, stage, provenance, downstream outcome, and times.
- Dual signatures: ES256 primary + ML-DSA-65, with `pending_pq` as an explicit state that is never plain valid.
- References and digests only; no secrets, no raw sensitive payloads.
- Versioned schema with a compatibility suite; the chain is per fleet, append-only, anchored periodically.

### 3. Interfaces and data model
```go
type Receipt struct {
    ID          string      // "rcp_" + Hash(Body without ID)
    SchemaVersion int
    Body        ReceiptBody
    Signatures  []Signature // EXCLUDED from Body digest
}
type ReceiptBody struct {
    PrevHash string; Seq uint64; FleetID string
    Actor AgentRef; PrincipalRef string
    DelegationID string; ChainHead string
    MandateDigest, PolicyDigest string
    EnvelopeDigest string
    ApprovalRef, ApprovalDigest string
    Stage string; Provenance []string
    Decision string; ReasonCode string
    Outcome Outcome // allowed_pending | succeeded | failed | not_executed | unknown | blocked | pending_pq
    DownstreamStatus, DownstreamRef string
    Executed bool; AgentIDMismatch *bool
    IssuedAt time.Time; CompletedAt *time.Time
}
type AnchorStamp struct { HeadHash string; HeadSeq uint64; TSA string; GenTime time.Time; Response []byte }
```
Outcome rules: `allowed_pending` before downstream; `succeeded` only if `executed`; `unknown` for reconciliation; `pending_pq` while the PQ leg is queued. `succeeded` with `executed=false` is invalid by verifier rule.

### 4. Invariants
- **H1** One receipt per verdict; no verdict without a receipt (except the stated signer-down gap).
- **H2** `ID == "rcp_" + Hash(Body without ID)` and `Body` is canonical.
- **H3** Dual signatures verify, or the verdict is `valid_primary_pq_pending` - never plain `valid`.
- **H4** `prev_hash` links the chain; a gap is detectable.
- **H5** Every bound field is covered by the signature (tampering any bound field fails verification).
- **H6** No secret or raw sensitive payload in the body.
- **H7** Schema versions are explicit; the verifier handles v1 and v2 separately.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Signer down | No signed receipt can be minted - stated gap; target: queue an unsigned decision record and sign on recovery (chain gap evident) |
| Downstream timeout/unknown | `unknown` outcome + reconciliation flag |
| PQ signer down | `pending_pq`; primary valid; never plain valid |
| Sink down | Spool locally (HLD target); alert at bound |
| Spool full | Fail closed consequential (D5); reads may continue without receipts (bounded exception) |
| Append error | Surfaced, not silent; `failed` result recorded only if append succeeds |
| Chain fork | Prevented by single-writer per fleet (P12) |

### 6. Security and privacy
Threats: agent-written receipts (self-attestation), receipt tampering, PII retention, forged approval linkage, PQ downgrade. Answers: receipts are written by the PEP, not the agent; signed chain + anchors; digest-only payloads; `pending_pq` verdict rules; approval fields bound in v2. Privacy: personal data references are pseudonymous; erasure is a tombstone that preserves the chain (P15).

### 7. Acceptance tests
Positive: a receipt verifies offline with both legs; a `pending_pq` receipt verifies as `valid_primary_pq_pending` and never as `valid`; a schema compatibility suite passes for v1 and v2.
**Negative controls:** tampering any bound field (envelope digest, approval digest, mandate digest, outcome, seq) fails verification; a receipt minted by the agent's key is rejected by the verifier's trust policy; `succeeded` with `executed=false` fails; a `pending_pq` receipt declaring no PQ signature must not be plain valid.

### 8. Rollout slices
S1: approval linkage fields in the receipt (schema v2). S2: envelope digest recompute from the retained envelope. S3: downstream result linkage + `unknown` state. S4: agentid mismatch reconciliation. S5: schema compatibility suite + published format.

### 9. Today vs target
Today [S]/[P]: dual-signed chains, offline bundles, PQ async pipeline, result receipts (`succeeded/failed/not_executed`), `blocked`, `allowed_pending`; hard blockers: approval fields, `envelope_digest` recompute, downstream reconciliation, `MaxClockSkew`/time, schema v2, KMS key trust. Exactly-once is not claimable.

### 10. Open questions
- What is the minimal field set that lets a stranger re-derive a verdict without the mandate bundle (P14)? *Owner: evidence/formats.*
- Is the receipt body canonicalized with JCS, and does the envelope canonicalization share it (P10)? *Owner: formats.*
- Receipt size budget: measured 6.1-6.4 KB dual-signed; how much headroom do v2 approval fields need? *Owner: evidence.*
- How is `agentid_mismatch` reconciled with downstream records, and who runs reconciliation? *Owner: evidence.*

---

## P14. Anyone can verify offline, and re-derive the verdict

**Impact:** core. **Invariants touched:** I6.

### 1. Context and root
Evidence the producer can change is testimony. If verification needs the vendor's service, the vendor is trusted with the answer; if it needs the network, it is unavailable exactly when it matters (incident, airgap, litigation hold). Root: the verifier must be a pure function over artifacts, must re-check every claim it can, must re-derive the verdict from the recorded inputs, and must state what it could not check.
Today [S]/[P]: offline evidence bundles and the CLI/HTTP verifier ship; hardened blockers remain (envelope recompute, approval fields, time policy); the PQ leg reports separately with exit code 3.

### 2. Target behavior
Given a bundle and a verifier (and optionally pinned trusted keys), a third party:
1. re-checks signatures (both legs or reports pending),
2. re-checks the chain,
3. re-checks attenuation across the delegation chain,
4. re-evaluates predicates against the recorded envelope fields,
5. checks status age and reports it,
6. checks the policy digest against the mandate bundle,
7. re-checks the envelope digest,
8. **re-derives the verdict** and compares it to the recorded decision,
9. prints exactly what it checked, what passed, what failed, and what it did **not** check.
No network access, ever. The verifier is open source and is the reference; no console is required.

### 3. Interfaces and data model
```go
type EvidenceBundle struct {
    SchemaVersion string
    Receipts []Receipt; Chains []Chain; Delegations []Delegation
    Profile ValidationProfile; MandateBundle *MandateBundle
    StatusTokens []StatusList; Approvals []Approval
    Anchors []AnchorStamp; SignerKeys []PublicKey
    Manifest BundleManifest // digests of each section
}
type CheckReport struct {
    Checked []CheckResult // id, passed, detail
    NotChecked []NotChecked // id, reason (e.g. "no trusted key supplied")
    Rederived *Verdict; Recorded Verdict
    StatusAgeAtVerification time.Duration
    PQLegs struct{ Complete, Pending int }
    Verdict string // VERIFIED | VERIFIED_PRIMARY_PQ_PENDING | INVALID | UNVERIFIED
}
```
CLI: `agentid evidence export|verify --file B --keys K --require-anchors`; HTTP: `POST /receipts/verify`, `GET /v1/keys`. Exit codes: 0 verified, 1 invalid, 3 pending PQ (so scripts never treat pending as success).

### 4. Invariants
- **V1** No network: verification performs zero external requests (asserted in tests).
- **V2** Complete report: every bound field is either checked or listed `not_checked` with a reason; the verdict never says "valid" when something needed was not checked.
- **V3** Re-derivation: the recomputed verdict equals the recorded one, or the report shows a diff and fails.
- **V4** Untrusted input: the verifier parses the bundle strictly, bounds sizes, and never executes bundle content.
- **V5** Key trust: a bundle's self-supplied keys are not trusted unless the caller pins them (`--keys`) or the verification is explicitly self-consistent-only.
- **V6** Status age is reported, not assumed fresh (conflict C2).

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Missing signer key | `not_checked` → UNVERIFIED (never VERIFIED) |
| Missing anchor under `--require-anchors` | INVALID |
| Status stale | Reported age; policy decides; authority-now claims refused |
| Unknown schema version | Explicit unsupported, not best-effort parse |
| Malformed canonicalization | INVALID with reason |
| Bundle refers to unavailable artifact | `not_checked` with reason |
| Network unavailable | Verification succeeds identically (test runs in a network namespace) |

### 6. Security and privacy
Threats: malicious bundle (parser exploit, zip bomb, path traversal), self-crafted bundle with attacker keys, verifier trusting bundle-declared policy, network exfiltration during "offline" verification. Answers: strict bounded parser, no code execution, pinned keys, digest checks against receipts, no network by construction. Privacy: the verifier can run entirely on the auditor's machine; the bundle is minimized to refs/digests, and can be redacted with tombstones (P15).

### 7. Acceptance tests
Positive: a fresh machine with no network verifies a good bundle, prints the full check report, and re-derives the recorded verdict.
**Negative controls:** a modified envelope digest is rejected; a missing signature does not exit 0; a self-crafted bundle signed with attacker keys is rejected unless self-consistency-only mode is explicitly requested; the verifier run with network available makes zero requests (assert with a local server that records connections); a bundle whose policy digest disagrees with the mandate fails.

### 8. Rollout slices
S1: check-report structure + `not_checked` discipline. S2: predicate re-evaluation from recorded fields. S3: verdict re-derivation for the shipped decision function. S4: status-age reporting + trusted-key pinning. S5: published conformance vectors (P20).

### 9. Today vs target
Today [S]/[P]: offline bundles + verifier + PQ leg report + exit 3; `VerifyEvidenceBundleRequireAnchors` + `--require-anchors` and `VerifyEvidenceBundleTrustedKeys` + `--keys` ship (LIMITATIONS S2-12/S2-13); envelope digest recompute and approval fields are hard blockers; time policy partial.

### 10. Open questions
- What exactly is "re-derive" when the receipt does not carry every input (stateful predicates need the receipt-time snapshot)? *Owner: evidence. Needed before claiming V3.*
- Bundle size and redaction trade-offs for a 7-year retention horizon. *Owner: evidence.*
- How are trusted keys distributed offline without a hosted dependency (release-signed key bundles)? *Owner: trust/distribution.*
- Does the verifier share a sans-IO core with the gate so the decision function is literally the same code (invariants over implementations, CF1)? *Owner: architecture - strongly recommended.*

---

## P15. Evidence has a lifecycle

**Impact:** supporting (load-bearing for the second half of the job: proof that does not disappear or leak). **Invariants touched:** I6.

### 1. Context and root
Proof that disappears fails the first half of the job; proof that leaks personal data fails the second. Evidence must be retained per policy, put on legal hold, erasable without destroying the chain, anchored over time, exportable in an open format, and disclosable to the principal in plain language.
Today [S]/[P]: evidence sinks ship (fsynced spool, webhook, object/S3 with Object Lock headers, HEC SIEM); an erasure-planner slice plans tombstones; anchoring is operator-scheduled and the demo anchor is an own mock, not an external TSA; RFC 3161 verification in-process against pinned roots ships.

### 2. Target behavior
- Customer-controlled immutable storage (WORM/object lock) or SIEM; retention and legal hold per mandate policy.
- Erasure of personal data that preserves the chain: a tombstone receipt records the redaction, hashes remain intact, and the successor head is re-anchored.
- External timestamp anchoring on a schedule (customer-selected TSA; trust material pinned in the bundle).
- Export in an open, versioned format.
- Plain-language disclosure to the principal: what the agent did, who allowed it, what was denied.

### 3. Interfaces and data model
```go
type RetentionPolicy struct { RetainFor time.Duration; LegalHold *HoldManifest; Redaction RedactionPolicy }
type HoldManifest struct { Matter string; Custodian string; SignedBy []Signature; Until *time.Time }
type Tombstone struct { ReceiptID string; RedactedFields []string; Reason string; ExecutedBy string; ExecutedAt time.Time; SuccessorHead string }
type DisclosureReport struct { Principal string; Period TimeRange; Actions []DisclosureEntry /* plain language */ }
```
Sinks: `evidence_dir`, `evidence_webhook`, `evidence_object_url` (+ lock mode/retain-until), `evidence_siem_url`. Lifecycle is executed by the sink (customer platform team), with the tombstone manifest as the only sanctioned mutation.

### 4. Invariants
- **Y1** Erasure never deletes a chain link: tombstone + recorded redaction + successor re-anchor.
- **Y2** Legal hold overrides retention expiry; the hold manifest is signed.
- **Y3** Export is complete and verifiable offline (P14).
- **Y4** Anchoring cadence is policy; staleness is a metric, never a decision dependency.
- **Y5** Disclosure to the principal is plain language and covers both allowed and denied actions.
- **Y6** Redactions are recorded; a redaction without a tombstone is a verification failure.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Sink down | Spool; alert at bound |
| Spool full | Fail closed consequential (D5); reads continue bounded |
| Legal hold misconfigured | Hold manifest signed and checked; a deletion attempt against a hold is refused and reported |
| TSA down | Anchoring queues; staleness reported |
| Erasure request mid-chain | Tombstone + successor re-anchor; verifier reports the tombstone |
| Retention executor deletes early | Object-lock plus signed hold manifest makes it detectable |

### 6. Security and privacy
Threats: silent evidence deletion, privacy leak in receipts, legal-hold evasion, erasure destroying auditability, anchor trust. Answers: WORM storage, signed hold manifests, tombstones, refs-not-payloads, pinned TSA roots, external TSA as the trust improvement over an operator-signed bucket stamp. Privacy: data-subject rights execute customer-side; the gate never deletes chain links.

### 7. Acceptance tests
Positive: redacting a subject's data leaves the chain verifiable and the tombstone visible; a legal hold blocks deletion.
**Negative controls:** a redaction that removes a hashed field without a tombstone must fail verification; a deletion attempted under legal hold must be refused; an anchor stamp with a mismatched head must fail; a bundle missing the tombstone but with a changed hash must fail.

### 8. Rollout slices
S1: retention policy field in the mandate + sink lifecycle wiring. S2: tombstone manifest + verifier support. S3: external TSA provisioning/rotation runbook execution with a real TSA. S4: disclosure report generator.

### 9. Today vs target
Today [S]/[P]: sinks shipped; Object Lock headers + bucket provisioning shipped; erasure planner partial; anchoring loop shipped but operator-scheduled; real external TSA is not claimed (own mock demo anchor; CMS verify against a Sectigo fixture).

### 10. Open questions
- Who runs the retention executor at the customer (platform team per the founder Q&A R9)?
- Which external TSA, and how is its root distributed and rotated offline?
- What is the plain-language disclosure format, and where is it delivered to the principal?
- Legal hold semantics across multiple customer-controlled stores: one manifest or per-store?

---

# F. Operating it (P16-P21)

## P16. Tools are discovered and classified, not hand-mapped

**Impact:** supporting. **Invariants touched:** I7, I2.

### 1. Context and root
Tools come and go by the hundreds; users will not wire each one. If a new tool arrives unclassified, the safe default must be "unknown consequential", not "read". Root: classification is policy data about effects, it must be discovered and signed, and it must never be lowered by the tool's own declarations.
Today [S]/[P]: manual mapping is the baseline; `doctor --discover` (offline and live stdio/HTTP) registers tools; wrap-mode auto-registration is opt-in; `classify propose|sign|apply` derives raise-only proposals from receipts.

### 2. Target behavior
- Tools register once per harness or gateway (MCP `tools/list`), with a schema digest.
- Effects are classified: `read, write, spend, deploy, delete, export, privilege`.
- New tools inherit policy; unknown consequential defaults to approval-required or denial.
- Schema drift is detected and re-opens classification.
- Registrations are signed data with provenance; server-declared annotations are untrusted hints; behavior-derived classification is raise-only (a stage never drops without explicit signed confirmation).
- Removed tools tombstone their registration.

### 3. Interfaces and data model
```go
type ToolRegistration struct {
    HarnessID, Server, ToolName string
    SchemaDigest, ManifestDigest string
    EffectClass string // read|write|spend|deploy|delete|export|privilege
    Source string      // auto | annotation | operator | behavior
    Provenance string  // untrusted (server-declared) | operator-signed
    APIScopes []string
    DiscoveredAt time.Time; TombstonedAt *time.Time
    Signature *Signature
}
```
Classification inputs in priority order: explicit operator mapping > signed registration > behavior-derived proposal > server annotation (untrusted) > default `side_effect`. Drift: a changed schema digest blocks and reclassifies.

### 4. Invariants
- **N1** Unknown effect ⇒ approval-required or deny; never `read`.
- **N2** Explicit mapping wins over auto-discovery; an auto tool cannot collide with an explicit action.
- **N3** A proposal never lowers a stage; lowering requires `--confirm-lower` and a signed report.
- **N4** A schema change re-opens classification and blocks until resolved.
- **N5** Server annotations alone cannot produce a `read` floor.
- **N6** Removed tools are tombstoned, not silently forgotten.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Discovery unavailable | Mapped tools only; unmapped consequential deny |
| Contradictory/malformed annotations | `side_effect` (fail closed) |
| Malicious server declares `readOnly` | Untrusted provenance; behavior raises over time; a read floor requires >=20 clean calls (shipped rule) |
| Schema drift mid-session | Reclassify; block pending |
| Registration store tampered | Signed registrations; verify before apply |

### 6. Security and privacy
Threats: malicious MCP server lying about effects, annotation spoofing, shadow tools appearing mid-session, supply-chain tool changes. Answers: untrusted provenance, raise-only behavior, signed operator overrides, drift digests. Privacy: tool names/schemas are metadata; schemas may reveal backend shape - customer-confidential.

### 7. Acceptance tests
Positive: a newly discovered tool inherits `side_effect`; an annotated read tool that performs writes is raised by receipt evidence.
**Negative controls:** a server declaring `readOnly` while the receipt shows a mutating method must be proposed as raised, and a test asserting it stays `read` must fail; an auto tool colliding with an explicit action must not override it; a lowered stage without the signed report must be refused.

### 8. Rollout slices
S1: registration store + signed apply. S2: discovery at wrap startup for configured servers. S3: behavior-derived raise-only proposals wired to `classify apply`. S4: drift detection in the envelope (P10 E5).

### 9. Today vs target
Today [S]/[P]: see §1. Effect-class taxonomy exists in the docs; automatic classification at registration is target; behavior classification is shipped raise-only.

### 10. Open questions
- What evidence raises a `read` floor (shipped: >=20 clean calls) and should the number be configurable?
- How is the effect taxonomy kept stable across harnesses (a tool's effect may differ by deployment)?
- Who signs operator overrides - the mandate owner or the security approver (HLD §4.3 floor says dual control for downgrades)?

---

## P17. Activation reaches a real denied receipt fast

**Impact:** supporting. **Invariants touched:** I7.

### 1. Context and root
A control that is hard to install is not in the path. The first value must be a **real denied receipt** in the developer's own workflow, without an account, card or server. Root: activation time is the product's adoption bottleneck; the metric must be time-to-first-denied-receipt, not signups.
Today [S]/[P]: `mint-dev`, `config check`, `doctor` (wiring report), `wrap`, `hook-serve`, TRY-IT levels, import matrix, signed template library with verified fetch all ship; the time-to-first-denied-receipt metric is not published.

### 2. Target behavior
- Install once per harness, gateway or workspace; one paste-in config.
- Accountless local activation; claim-later accounts only for team sync/control.
- `doctor` checks config, keys, delegation, tools, policy, downstream before enforcement.
- Shadow mode first (bounded per C1); a mandate-pack library; dry-run migration from existing hooks/proxies.
- The published metric is time to first denied receipt, measured in a fresh environment with machine, date and method.

### 3. Interfaces and data model
`agentid quickstart`, `mint-dev --out DIR`, `config check --file`, `doctor [--config|--import|--import-mcp|--import-matrix|--discover|--discover-live]`, `wrap --config -- CMD`, `template fetch --url --trusted-signer`, `pack fetch --control-plane`, `hook-serve`. First-run target: `agentid quickstart` → a denied over-cap call → an offline-verified bundle, all local.

### 4. Invariants
- **U1** No account, card, or hosted service is needed for the first denied receipt.
- **U2** Every step is doctor-verifiable; misspelled config keys are surfaced by the effective-policy report (accepted parser debt otherwise).
- **U3** Migration is dry-run first: import → draft → diff → apply.
- **U4** Enforce only after a shadow window or explicit operator choice; the mode is visible in the receipt.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Misspelled config key silently ignored | Accepted debt; `doctor` prints effective policy so it is visible |
| Network unavailable | Local path still works; template fetch degrades |
| Wrong harness descriptor | Import matrix reports mismatch, keeps drafts |
| Existing hooks conflict | Dry-run diff before replace; never auto-remove |
| No downstream credential | Doctor fails with the exact missing item |

### 6. Security and privacy
Threats: insecure defaults (production keys in dev), copied configs with secrets, migration replacing a working guard. Answers: dev keys labeled and rejected in production, secret scanning of imports, dry-run, no auto-enforce. Privacy: doctor reports credential environment variable *names*, never values.

### 7. Acceptance tests
Positive: in a fresh container, the documented sequence reaches a denied consequential call with a receipt and an offline verification; the elapsed time is published with method.
**Negative controls:** `doctor` must fail on a config with a bad key, no delegation, or no downstream credential, listing each; a migration must not modify the existing config before the diff is confirmed; production must refuse dev keys.

### 8. Rollout slices
S1: quickstart to denied receipt benchmark and publication. S2: one paste-in config per harness. S3: import matrix dry-run for all descriptors. S4: mandate-pack library v1. S5: claim-later accounts.

### 9. Today vs target
Today [S]/[P]: commands ship; the metric is not published; per-harness setup is still process-local (roadmap C6/C8).

### 10. Open questions
- What is the exact measured time-to-first-denied-receipt today, and on which machine? *Owner: product/devrel. Unmeasured so far.*
- Which pack is the first pack (coding agent with repo credentials? support refund?) - the founder Q&A locks the wedge to coding/ops agents with production credentials. *Owner: product.*
- Do we ship an npm launcher/Homebrew/container as the primary install? (Homebrew tap exists; npm unpublished; container exists.)

---

## P18. Operations are bounded and fail closed

**Impact:** supporting. **Invariants touched:** I7, I1.

### 1. Context and root
A safety control that becomes unavailable must not become permissive, and it must not become a page factory. Root: availability is bought with bundles, TTLs and capacity planning, never with permissive fallbacks; and the latency budget is a product property because it sits between an agent and its work.
Today [P]: local deny path measured p95 8.4 ms (n=200, one laptop, 2026-12-12); 8-way concurrency suite artifact; HA is a target; OTel emission is opt-in; no production QPS proof.

### 2. Target behavior
- A p95 latency budget for the decision path (deny <25ms local target; allow path reported separately with downstream time, never hidden).
- HA self-hosted deployment (stateless gate replicas + shared durable stores).
- OTel-compatible spans and metrics; capacity limits; upgrade/migration paths; DoS resistance (bounded request size, timeouts, rate limits).
- A broker outage denies or queues per declared policy; it never silently allows.
- Error budget: 99.9%/month per replica set (target); burning it pauses shadow→enforce promotions.

### 3. Interfaces and data model
Metrics: decision latency histogram by outcome, deny-reason counts, approval latency, paging rate, spool depth, sink lag, anchor staleness, classification drift. `otel_endpoint` OTLP spans bound to receipt ids. `/healthz`, `/metrics` (when mounted). Timeouts, max request bytes, rate limits.

### 4. Invariants
- **O1** Fail closed on policy/status unavailable.
- **O2** The deny-path p95 stays within the local budget; the allow path reports downstream time separately.
- **O3** Under overload, the gate sheds load as explicit denials, never as allows.
- **O4** The decision path is horizontally replicable (stateless except via shared stores).
- **O5** An upgrade never runs two incompatible receipt/format versions without an explicit migration.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Broker down | Agents lose access (no ambient fallback) |
| Overload | Explicit denials, backpressure |
| Downstream slow | Timeout → `unknown`, separate latency line |
| Store partition | Bounded-staleness decisions per TTL, then deny |
| Metrics endpoint down | Decisions unaffected (observability is not in the decision path) |

### 6. Security and privacy
Threats: DoS of the gate as a way to force fail-open pressure, metric leakage, resource exhaustion. Answers: fail closed under pressure, bounded inputs, rate limits, metrics without secrets (hashed ids). Privacy: spans carry receipt ids and reason codes, not payloads.

### 7. Acceptance tests
Positive: a load test at fleet QPS shows p95 within budget and zero fail-open decisions; a failure-injection run (gate down) shows no downstream calls.
**Negative controls:** under overload with policy unavailable, the count of allows must be zero (a test asserting allows under pressure must fail); a metrics outage must not change decisions.

### 8. Rollout slices
S1: latency histograms + deny-reason metrics. S2: load-shedding with explicit denials. S3: HA replicas + shared store. S4: DoS bounds + upgrade runbook. S5: error-budget policy wired to promotion gates.

### 9. Today vs target
Today [S]/[P]: measured local deny p95 8.4 ms; concurrency suite; opt-in OTel; HA/stores target; no production fleet measurement; allow-path budget TBD-with-owner.

### 10. Open questions
- What is the downstream-included allow-path latency budget and harness? *Owner: evidence-plane. Needed before step 5.*
- Which HA store backs the chain append (single-writer vs CAS)?
- What is the DoS model (request size, concurrency, auth)?

---

## P19. The broker is the most privileged component

**Impact:** supporting. **Invariants touched:** I3, I5, I6.

### 1. Context and root
The broker holds credentials, signs receipts and enforces policy; compromising it forges authority. Root: the broker must be least-privileged itself, its keys protected, its releases signed, its threats modeled including the ones it trusts (approver, agent, operator), and its failure contained.
Today [S]/[P]: gate-key custody via file, AWS/GCP KMS, or an external signing command; rotation ceremony with dual control; signed releases (v0.4.0: SHA256SUMS cosign signature Verified OK) from a workflow that also emits SBOM/provenance; the three mutants are specified in the agent-identity threat model, and no executed mutant evidence is recorded in agentid-core's limitations ledger.

### 2. Target behavior
- Least privilege for the broker (no broader downstream credential than needed).
- Keys in KMS/HSM where available; no dev signers in production.
- Signed releases and SBOM; reproducible build evidence.
- A threat model covering compromised agent, approver and broker, collusion, replay, downgrade, and prompt injection inside approval context.
- The three mutants pass before any enforcement deployment: M1 credential leakage, M2 audit reconstruction, M3 right to be forgotten.

### 3. Interfaces and data model
`signer_key | signer_kms_provider=awskms|gcpkms | signer_command*` (mutually exclusive); `rotate request|approve|status`; release artifacts (per-platform binaries, SHA256SUMS, cosign bundle, SBOM, provenance); mutant harness (M1/M2/M3) with exit conditions in the threat model.

### 4. Invariants
- **Z1** Production rejects dev signers and dev attestors.
- **Z2** Under KMS/HSM custody no private key enters the process.
- **Z3** Broker compromise blast radius ≤ live leases (minutes), and evidence remains verifiable offline against published keys.
- **Z4** Releases are signed and the SBOM is published.
- **Z5** Mutants pass before an enforcement deployment, and the mutant suite can fail (positive control).

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Broker compromised | Revoke leases/keys, rotate; past receipts still verify; new authority stops |
| Approver + agent collude | Dual control with distinct keys and roles; still bounded by mandate |
| Key downgrade | Pinned digests, monotonic versions, algorithm fixed per kid |
| Signer down | No signed receipts (stated); queue target |
| Release tampering | cosign verification |

### 6. Security and privacy
Trust boundaries from the threat model: Zone 0 is attacker-controlled by design; the broker is trusted but compromise-contained; approval channels are semi-trusted. Privacy: broker logs redact secrets; evidence holds refs.

### 7. Acceptance tests
Positive: the M1/M2/M3 mutant harness passes on the built system with its documented exit conditions.
**Negative controls:** the same mutants must **fail** on a deliberately vulnerable build (otherwise the mutants prove nothing); production with `DevSigner` refuses to start (existing test); a release without a cosign signature is rejected by the documented install path.

### 8. Rollout slices
S1: mutant harness executable in CI. S2: per-customer key separation option. S3: native PKCS#11 binding (target). S4: reproducible release evidence.

### 9. Today vs target
Today [S]/[P]: KMS custody for AWS/GCP, external command custody, rotation dual control; the mutants are specified in the agent-identity threat model and no executed mutant evidence is recorded in agentid-core's limitations ledger; native HSM is target; no certification claimed.

### 10. Open questions
- Per-customer key separation: shared keys with tenant-scoped signatures vs per-customer keys? *Owner: security/ops.*
- Who operates the root of trust for self-hosted deployments, and how are keys handed over?
- What is the reproducible-build bar we publish?

---

## P20. Interoperability is the point

**Impact:** supporting. **Invariants touched:** I6.

### 1. Context and root
A trust product that only its vendor can verify is a log. A format only one implementation can read is a lock-in. Root: the receipt, the mandate, and the verifier must be open, versioned, and testable by others, and the standards we cite must be mapped including the gaps.
Today [S]/[P]: Go-only (no second-language verifier); the agent-identity repo reports verifier slices for OIDC ID tokens, RFC 8693, SPIFFE IDs, SCIM lifecycle and NGAC-style graphs; a standards matrix exists with statuses including "not shipped"; MCP, OAuth/OIDC verifier slices, SPIFFE and SCIM are partial with the IdP/issuer stack not shipped.

### 2. Target behavior
- OAuth 2.1 and RFC 8693, SPIFFE-style identity, MCP, OIDC, SCIM where applicable.
- An open receipt and mandate format with conformance vectors.
- A NIST mapping that includes gaps (the standards matrix is the model).
- The verifier is the reference, not a proprietary console.

### 3. Interfaces and data model
Formats: `agentid-receipt/v1`, `agentid-mandate/v1`, `agentid-pack/v1` (exists as a name), `evidence-bundle/v1`. Conformance vectors: JSON fixtures + expected CheckReport + verifier CLI invocation. Standards mapping document with status values (implemented/partial/planned/design target/deferred/open).

### 4. Invariants
- **J1** Formats are versioned and open (Apache-2.0 verifier).
- **J2** Vectors are language-neutral test data, not a second implementation.
- **J3** The NIST mapping includes a "where we are behind" section (the standards matrix already does).
- **J4** No hosted dependency for verification.
- **J5** A conformance claim names its vectors and their results.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Format drift | Versioned schemas; old versions still verify |
| Implementation divergence | Vectors are the arbiter |
| Console creep | Verifier-first rule: any feature must be possible offline first |
| Overclaiming standards | Matrix status is the gate; "partially implemented" is the maximum many rows may claim |

### 6. Security and privacy
Threats: verifying the wrong artifact, trusting a bundle's self-declared keys (P14 V5), proprietary verification becoming a trust bottleneck. Answers: pinned vectors, explicit statuses, open verifier. Privacy: vectors contain synthetic data only.

### 7. Acceptance tests
Positive: every published vector passes in the reference verifier with the documented exit code.
**Negative controls:** a known-bad vector (tampered signature, wrong digest) fails; a verifier claiming to check a field it does not must fail its own report test; no claim of a second-language implementation.

### 8. Rollout slices
S1: publish the receipt/mandate/bundle schemas + vectors. S2: conformance CLI (`agentid conformance run VECTORS`). S3: NIST mapping refresh with gaps. S4: OAuth server-stack evaluation (target, not V1).

### 9. Today vs target
Today [S]/[P]: Go-only; verifier slices in the agent-identity repo; standards matrix with honest statuses; no OAuth issuer, no SPIRE stack, no second language.

### 10. Open questions
- Do we publish a conformance badge/checklist (CATEGORY §3 names it as a moat mechanism)?
- Which OAuth pieces are worth shipping vs left to the customer's IdP?
- NGAC usage remains cited-not-verified while ANSI/INCITS 499-2013 is paywalled (agent-identity V8) - does this design rely on NGAC at all? (It does not; noted.)

---

## P21. Claims never exceed proof

**Impact:** supporting. **Invariants touched:** I7.

### 1. Context and root
A trust product's worst failure is a true mechanism described with a false reach: the first incident or audit discredits everything, including the parts that worked. Root: every public claim must be paired with a today/target split and a check, and honesty phrases must be pinned so copy edits cannot drift.

### 2. Target behavior
- Every public claim carries a today/target split and a check (test, gate, or cited artifact).
- No certification, customer or endorsement claim that is not true.
- Honesty phrases are pinned by tests (the playground UX regression tests already pin some).
- LIMITATIONS is updated every task; the claims gate stays green.

### 3. Interfaces and data model
`docs/reference/claims-register.md`; `scripts/check-claims.sh` (vocabulary gate); `scripts/check-limitations.sh`; `scripts/require-limitations-update.sh`; `.githooks/pre-commit`; pinned honesty tests (`playground/.../ux-regressions.test.ts`).

### 4. Invariants
- **W1** Every claim has a check or an explicit target label.
- **W2** Banned vocabulary (certification, unqualified "SOC 2 compliant", "tamper-proof") never ships.
- **W3** Honesty phrases are pinned by executable tests.
- **W4** LIMITATIONS is current for the change.
- **W5** A gate PASS is vocabulary compliance, not honesty proof - stated wherever the gate is cited.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Claim drift in new copy | Pinned tests fail; gate fails |
| New doc bypasses the gate | Findability: one indexed home; review catches |
| Gate passes but the claim is semantically false | Human review + adversarial review; the gate cannot prove semantics |
| Certification word in an honest context | Reword, not weaken (as HLD did) |

### 6. Security and privacy
Threats are reputational and legal rather than cryptographic: overstated compliance, implied customer endorsement, unverified benchmark numbers. Answers: labeled targets, sourced numbers with denominators, no customer names without permission. Privacy: claims must not leak customer details.

### 7. Acceptance tests
Positive: `scripts/check-claims.sh` passes on the repo.
**Negative controls:** a fixture document claiming "SOC 2 certified" or "tamper-proof" must fail the gate; a claim without a today/target label must fail review; a copied benchmark number without its method/denominator must fail the docs review.

### 8. Rollout slices
S1: claims register for the current surface. S2: pinned honesty tests extended per surface. S3: a CI job that runs the gate on every doc change.

### 9. Today vs target
Today [S]: claims gate green, honesty phrases pinned, LIMITATIONS enforced. [P]: semantic honesty is reviewer-enforced, not gate-enforced.

### 10. Open questions
- How do we test semantic overclaim, not just vocabulary? (A reviewer checklist is the current answer.)
- Does every receipt/evidence claim link to a LIMITATIONS entry?

---

# G. Closing

## G.1 Coverage ledger

| Point | Impact | All 10 sections | Status |
|---|---|---|---|
| P1 | core | yes | designed |
| P2 | core | yes | designed |
| P3 | supporting | yes | designed |
| P4 | supporting | yes | designed |
| P5 | supporting | yes | designed |
| P6 | supporting | yes | designed |
| P7 | supporting | yes | designed |
| P8 | core | yes | designed |
| P9 | core | yes | designed |
| P10 | core | yes | designed |
| P11 | core | yes | designed |
| P12 | core | yes | designed |
| P13 | core | yes | designed |
| P14 | core | yes | designed |
| P15 | supporting | yes | designed |
| P16 | supporting | yes | designed |
| P17 | supporting | yes | designed |
| P18 | supporting | yes | designed |
| P19 | supporting | yes | designed |
| P20 | supporting | yes | designed |
| P21 | supporting | yes | designed |

**21 of 21 designed, zero partial.** Depth is unequal by intent (core points carry more mechanism), but no point is a stub.

## G.2 Decision records proposed by this design

These extend (and sometimes supersede parts of) the HLD's D1-D12. Format: decision, alternatives, consequences, confidence, reversibility, reevaluation trigger.

- **A1 - Shadow is bounded by custody and irreversibility.** Shadow trials run only on covered paths (P8) and never for spend/delete/deploy/privilege/export; they are time-boxed and reported as advisory, not enforced. *Alternatives:* unlimited shadow (measurement) or no shadow (blind enforcement). *Consequences:* less shadow data on irreversible classes; I1 stays honest. *Confidence:* medium. *Reversibility:* two-way (policy). *Reevaluate:* when denial data shows shadow on reversible effects predicts enforce false positives.
- **A2 - Current authority and historical validity are separate claims.** Online: next-call revocation bounded by max-age. Offline: validity at decision time + reported status age. *Alternatives:* one merged claim (impossible offline) or dropping offline revocation reporting. *Consequences:* two public sentences instead of one; the verifier prints `VALID_AT_DECISION_TIME`. *Confidence:* high. *Reversibility:* one-way (customer-facing semantics). *Reevaluate:* never silently; only by a superseding ADR.
- **A3 - The approval product surface is the signed artifact, not a UI.** Channel adapters and a minimal authenticated review endpoint; no console. *Alternatives:* build an approval UI (scope creep, auth liability) or no approval surface (channel-only, unverifiable). *Confidence:* high. *Reversibility:* two-way. *Reevaluate:* if ticket/IdP integrations cannot express dual control.
- **A4 - Mandate is the sole source; projections carry its digest.** Legacy three-file config is import-only. *Alternatives:* projection as a second source (drift) or no projections (per-harness over-grant). *Confidence:* high. *Reversibility:* one-way for digest lineage. *Reevaluate:* on a second distribution format.
- **A5 - Non-bypassability is graded G1-G4 and claimed only as proven.** The coverage report is a defect ledger. *Alternatives:* a binary claim (dishonest at G1-G2) or no claim (no product). *Confidence:* medium-high. *Reversibility:* one-way once externally used. *Reevaluate:* when egress control is standard in target deployments.
- **A6 - The verifier reuses the gate's sans-IO decision core.** *Alternatives:* an independent second implementation (stronger independence, double cost) or verifier-only re-derivation (divergence risk). *Consequences:* re-derivation is literal, but a shared bug is shared. *Confidence:* medium. *Reversibility:* two-way (internal). *Reevaluate:* if an external implementer wants the format (P20) - then independence comes from them.
- **A7 - Budgets reserve atomically across ancestors.** *Alternatives:* post-hoc sum (over-spend under concurrency). *Confidence:* high. *Reversibility:* two-way. *Reevaluate:* if reservation contention dominates at fleet scale.
- **A8 - `unknown` is a first-class receipt outcome.** *Alternatives:* force succeeded/failed (lies). *Consequences:* reconciliation is explicit work. *Confidence:* high. *Reversibility:* one-way (evidence semantics). *Reevaluate:* never; extend only.

## G.3 Open questions with owners

| # | Question | Owner | Needed before |
|---|---|---|---|
| 1 | Which buyer opens the wallet first (security, platform, compliance)? | Founder/product | Next 10 conversations |
| 2 | Lease granularity: per-call vs per-session | Broker | Roadmap step 3 |
| 3 | Status distribution: push vs pull per deployment | Control-plane | Roadmap step 7 |
| 4 | Multi-region evidence chains (D4 deferred) | Architecture | Second region |
| 5 | Numeric autonomy-promotion bars | Control-plane | Roadmap step 6 |
| 6 | Production attestor default (SPIRE/mTLS/cloud) | Platform | Any production claim for P6 |
| 7 | HA-safe consumption store | Gate/persistence | HA |
| 8 | Allow-path latency budget (downstream included) | Evidence-plane | Roadmap step 5 |
| 9 | Egress-control feasibility in target deployments | Platform | G3 claims |
| 10 | Verdict re-derivation inputs for stateful predicates | Evidence | Claiming P14 V3 |
| 11 | Approval channel reference transport | Approvals | Trusted-approver rollout |
| 12 | Semantic-overclaim testing beyond vocabulary | Product/docs | P21 target completion |
| 13 | External TSA selection and root distribution | Evidence/ops | Real anchoring |
| 14 | Unit registry for typed values | Policy/types | Cross-harness packs |

## G.4 Vision trace

Every VISION point lands: P1 §B, P2 §B, P3 §B, P4 §B, P5 §C, P6 §C, P7 §C, P8 §D, P9 §D, P10 §D, P11 §D, P12 §D, P13 §E, P14 §E, P15 §E, P16 §F, P17 §F, P18 §F, P19 §F, P20 §F, P21 §F. No vision element is omitted; the six invariants are mapped in §A.2; the customer segments in §A.1; the standards and threat sources in §A.3 and P20/P19.

## G.5 Self-audit (design-invariant families)

- **Trade-offs (1):** each core point names at least one serious alternative (P2, P8, P9, P10, P12, P14, P1).
- **Quantified NFRs (3, 15):** measured deny-path p95 8.4 ms with its denominator and machine; revocation bound formula; receipt sizes. Anything unmeasured is labeled target or TBD-with-owner.
- **Failure rows consistent with durability (7, 30):** spool-full fails closed; `unknown` never reads as success; no row contradicts a durability promise.
- **Measurement integrity (25, 39, 40):** the benchmark's n and method travel with it; simulation is production-weighted by construction; private payloads are compared by digest/shape, not content.
- **Reversibility labels (22):** A1-A8 carry them.
- **ADR completeness (8):** A1-A8 have alternatives, consequences, confidence, trigger.
- **Criteria/baselines/dates/owners (9):** open questions have owners; phase gates cite baselines to be measured in the shadow window; no dates are claimed.
- **Persona/scenario trace (62):** §A.1 personae each map to points; P17 covers the first-run path.
- **Cost arithmetic:** recomputed from the measured receipt sizes - 10k/day × 6.1-6.4 KB = 61-64 MB/day; 100k/day × 6.1-6.4 KB = 610-640 MB/day; ×365 ≈ 22-23 GB/yr and ≈ 223-234 GB/yr dual-signed. This is arithmetic on a measured unit size, not a customer measurement.
- **Present-tense re-verification:** no code was executed for this document; "today" statements are taken from LIMITATIONS.md and HLD §9 as of 2026-12-22 and are not independently re-tested here. Repository gates were not run as part of writing this design; see the delivery note for what ran.

## G.6 Sources

- `docs/ideal-state/VISION.md` (v0.1, 2026-12-22) - the 21 points, six invariants, template.
- `docs/agentid-from-first-principles.md` (2026-12-22) - root cause, positioning, founder decision §10.
- `docs/authority-broker/MANIFESTO.md`, `docs/authority-broker/CATEGORY.md` (2026-12-22) - category, must-haves, anti-patterns, moat, open questions.
- `docs/architecture/ideal-state-design.md` (2026-12-12, audit pass 2026-12-13) - the existing HLD; decisions D1-D12.
- `docs/LIMITATIONS.md` (kept current) and `README.md` - the today ledger.
- agent-identity: `docs/reference/standards-matrix.md`, `docs/security/threat-model.md`, `intent-work/agentid-founder-qa/transcript.md` - standards mapping, threats, founder intent (Rounds 15-18, 30-32, 38-39 especially).
- `intent-work/design-agent/INVARIANTS.md`, `intent-work/agentid-page-revamp/DESIGN-PRACTICES.md` - the design-agent's contract.
