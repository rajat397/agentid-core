<!-- Ideal-state point P1. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P1. The mandate is one signed, readable object

**Rev 2026-12-22:** AllowBlock comment aligned to exact `(effect, action, system)` grants (adversarial review finding 1).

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
    Allow            AllowBlock      // exact (effect, action, system) grants, caps, windows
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
