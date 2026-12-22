<!-- Ideal-state point P2. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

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
