<!-- Normative spec P2. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P2. Delegation only narrows, provably

**Rev 2026-12-22:** constraint schema types defined; the SHOULD requirement now has its §8 vector row; R02 cross-references the mandate-level tuple rule (adversarial review findings 10, 20; see also finding 1 in P1).

**Rev 2026-12-22 (round 2):** the delegation's `subject`/`actor` use the shared `PrincipalRef`/`AgentRef` owned by P5 §3 instead of an undefined `Ref` (re-review N2).

**Rev 2026-12-22 (round 3):** R02 states that a hop's pair set cannot confine an effect class; per-hop effect confinement must be expressed by predicates or the stage ceiling (pass-3 P3-19).

**Impact:** core. **Invariants touched:** I2.

## P2.1 Scope and conformance target

This point governs the delegation lattice: the attenuation function, the per-dimension narrowing rules, hierarchical budget accounting, and chain verification at use. It does not govern the signature format of a hop (P13), the identity of the actor at a hop (P5/P6), or the approval that a hop may require (P7).

Conformers: the **delegation issuer** (compiler and any agent that requests a child), the **gate** (verifies and evaluates chains), and the **budget store**.

## P2.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P2-R01 | MUST | A child delegation MUST be equal or narrower than its parent on every dimension, computed by one attenuation function (lattice meet) that is the only constructor of child constraints. | I2 | T-P2-R01 | §B P2 §4 |
| P2-R02 | MUST | Permissions MUST be sets of exact `(action, system)` pairs. Separate action lists and system lists MUST NOT be intersected or combined independently anywhere in the chain. The root mandate states its grants as exact `(effect, action, system)` tuples (P1-R03); a hop's pair set is the `(action, system)` projection of those grants and never a cross-product of separate lists. Because a hop names no effect, a hop confines an effect class only through a predicate (P3) or the mandate's `stage_ceiling` (P11-R05, P1 §3): a hop that must confine an effect class MUST carry such a predicate, or the mandate ceiling must already exclude the stage that could reach it, and the pair set alone never narrows an effect class. | I2 | T-P2-R02 | §B P2 §3 |
| P2-R03 | MUST | Each dimension MUST narrow by its rule: `max`/`sum_max` child ≤ parent; `min` child ≥ parent; `eq` equal; `in` child set ⊆ parent set; `window` child interval ⊆ parent interval; `cosign_above` child threshold ≥ parent threshold; obligations child ⊇ parent; data classes child ⊆ parent; expiry child ≤ min(parent expiry, requested expiry); depth ≤ profile cap. | I2 | T-P2-R03 | §B P2 §3 |
| P2-R04 | MUST | A predicate kind with no registered attenuation rule MUST cause issuance to fail with `unknown_dimension`. It MUST NOT pass through unchecked. | I2 | T-P2-R04 | §B P2 §4 |
| P2-R05 | MUST | Consuming a child budget MUST reserve atomically on every ancestor budget key in one transaction, and total consumption under any subtree MUST NOT exceed the ancestor cap. | I2 | T-P2-R05 | §B P2 §3 |
| P2-R06 | MUST | A revoked or expired intermediate hop MUST invalidate the entire descendant chain at the next consequential call (status checked per hop). | I1 | T-P2-R06 | §B P2 §5 |
| P2-R07 | MUST | An unknown or malformed attribute at evaluation MUST yield indeterminate, and indeterminate MUST block a consequential action (never allow). | I7 | T-P2-R07 | §B P2 §4 |
| P2-R08 | MUST | A cycle in the parent graph MUST be rejected at issuance, and the depth cap MUST be enforced as a second bound. | I2 | T-P2-R08 | §B P2 §5 |
| P2-R09 | MUST | The gate MUST re-verify attenuation over the presented chain at use time; issuance-time attenuation alone is insufficient, and a chain that verifies signatures but exceeds an ancestor constraint MUST be denied. | I2 | T-P2-R09 | §B P2 §2 |
| P2-R10 | MUST | Numeric comparison MUST use typed minor-unit arithmetic with checked overflow; an overflow or unit mismatch yields indeterminate and denies. | I7 | T-P2-R10 | §B P2 §5 |
| P2-R11 | SHOULD | The attenuation suite SHOULD include property-based tests over generated mandates plus a mutation harness proving the suite catches separate-list intersection. | I2 | T-P2-R11 | §B P2 §7 |

## P2.3 Data model

```text
Delegation
  id            string REQUIRED
  subject       PrincipalRef REQUIRED (P5 §3)  the human/org authority originates from
  actor         AgentRef REQUIRED (P5 §3)      this hop's agent
  parent_id     string REQUIRED  empty only for a root
  depth         uint   REQUIRED  0 at root; ≤ profile cap (V1: 3)
  constraints   Constraints REQUIRED always present (an unbounded grant is rejected)
  issuer_kid    string REQUIRED
  status_ref    string REQUIRED  points at the status list covering this hop
  attestation   Attestation OPTIONAL
  issued_at     time REQUIRED
  expires_at    time REQUIRED
  signatures    []Signature REQUIRED (≥ 1 primary; PQ leg optional per P13)

Constraints
  permissions   []Permission  REQUIRED  exact (action, system) pairs
  predicates    []TypedPredicate OPTIONAL
  budgets       []BudgetRef   OPTIONAL  hierarchical keys + caps
  obligations   []ApprovalObligation OPTIONAL
  data_classes  []string      OPTIONAL
```

Constraint schema types (a field is non-empty unless marked otherwise):

```text
Permission          {action: string, system: string} - one exact pair
BudgetRef           {key: string, cap: {amount: integer minor units, unit: string}}
                    key is path-structured (org/team/agent/session)
ApprovalObligation  {approver_role: string, dual: bool, reason: string}
                    one required approval at this hop; the set unions along the chain
```

Attenuation signature: `Attenuate(parent Constraints, child Constraints) (Constraints, error)` - lattice meet; any unknown dimension is an error. Budget keys are path-structured (`org/team/agent/session`); a reservation token is single-use and bound to the envelope digest.

## P2.4 State machines

Chain state at use time:

| State | Condition | Consequential outcome |
|---|---|---|
| `valid` | every hop signature verifies, every hop status fresh and not revoked, attenuation holds | proceed to policy evaluation |
| `attenuation_violation` | any hop exceeds its parent | deny (`AT-E001`) |
| `revoked` | any hop revoked | deny (`AT-E006`) |
| `expired` | any hop past `expires_at` | deny (`AT-E007`) |
| `unverifiable` | parent missing/corrupt, cycle, depth exceeded, status unavailable | deny (fail closed) |

Any hop in a non-`valid` state makes the chain non-`valid`. There is no partial chain and no "skip the bad hop". Budget reservation state: `reserved` → `committed` | `released`; a reservation whose TTL elapses without commit returns to available (never silently commits).

## P2.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `AT-E001` | attenuation violation or `unknown_dimension` | deny (issuance blocked; use-time denied) |
| `AT-E002` | missing or corrupt parent delegation | deny |
| `AT-E003` | parent-graph cycle | reject at issuance |
| `AT-E004` | budget race lost / over-budget | deny the losing request |
| `AT-E005` | integer overflow or unit mismatch | indeterminate ⇒ deny |
| `AT-E006` | revoked hop | deny whole chain |
| `AT-E007` | expired hop or expired approval-budget window | deny |
| `AT-E008` | depth cap exceeded | reject at issuance; deny at use |
| `AT-E009` | status unavailable for a hop | deny consequential |

No error maps to allow. All are terminal for the request; a new request is needed after the operator fixes the chain.

## P2.6 Security considerations

Mitigated by this point: cap laundering across hops (ancestor reservation), type confusion (P3 typed values), approver downgrade (obligation union), data-class laundering (subset rule), window extension (interval inclusion), permission cross-product (pair semantics), forged-narrow-at-issue/wider-at-use (both issuance and use-time verification).

Not mitigated: a compromised intermediate hop can still deny or narrow (availability attack), a stolen hop signing key (P19), and a downstream that ignores the broker's scope because it accepts the same static key from elsewhere (P8/P9 coverage grades). Constraints may reveal customer policy structure; treated as mandate-class confidential.

## P2.7 Privacy considerations

Constraint values can include amounts, system names and data-class labels. Receipts MUST store digests and references for these, not raw values (P13). Delegation subjects are references (issuer+subject), not emails. Budget keys MUST NOT embed personal data; if a deployment needs per-user budget keys, the key MUST be an opaque identifier mapped outside the evidence chain.

## P2.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Random valid chains satisfy child ⊑ parent on all dimensions. | A mutated attenuator that widens one dimension is caught by the property test. | Hand-built chain where dimensions individually narrow but the combination widens is caught. |
| R02 | Pair intersection admits only pairs present in both. | The historical separate-list intersection (actions ∩ actions, systems ∩ systems) is caught by the mutated-implementation test. | `(read, prod-db)` + `(delete, staging)` must not yield `(delete, prod-db)`; a hop whose pair set admits `prod-db` cannot confine it to `read` by pairs alone - without a predicate or a stage ceiling the `delete` grant still reaches the gate. |
| R03 | Each dimension's boundary case (equal) passes; narrower passes. | Each dimension's widening case fails. | `cosign_above` lowered (fewer approvals) is rejected; obligations removed is rejected. |
| R04 | A registered kind attenuates. | An unregistered kind aborts issuance. | Smuggling a new kind through an alias name still aborts (registry keyed by canonical kind). |
| R05 | Three-hop chain: child consumes; ancestors' remaining caps all decrease atomically. | A post-hoc sum implementation over-concedes under concurrency and is caught. | The "$2,000 becomes $6,000 across three hops" case is denied. |
| R06 | Revoking a middle hop denies the leaf on the next call with a receipt. | A gate that checks only the leaf status allows and is caught. | A cached status inside max-age is used; past max-age it denies. |
| R07 | Malformed attribute denies. | A default-false evaluator that allows on parse error is caught. | JSON `"2000"` string against numeric cap is indeterminate. |
| R08 | Depth 3 chain accepted; cycle rejected at issuance. | A self-parent delegation is rejected, not looped. | A DAG that reconverges to an ancestor is rejected as a cycle. |
| R09 | A signed chain that exceeds the root cap is denied at use. | Verifying signatures only (no attenuation at use) is caught. | An attacker re-signs a valid-looking but widened hop; use-time check denies. |
| R10 | Minor-unit arithmetic exact at the cap boundary. | Float arithmetic that loses a cent is caught. | `int64` overflow via two large caps denies instead of wrapping. |
| R11 | Property suite plus mutation harness run green over generated mandates. | The harness applied to a mutated attenuator that intersects actions and systems separately is caught. | A registered dimension with no generator is reported uncovered, not silently skipped. |

## P2.9 Conformance profile

`agentid-conformance/P2/v1-core`: P2-R01..R10. `v1-full`: adds R11. An implementation may claim P2 without P14, but any claim of multi-hop delegation requires the pair-semantics negative control to pass against a mutated attenuator, and the evidence MUST be published.

## P2.10 Today vs target

> **Superseded (2026-12-26):** this table is the 2026-12-22 design-time
> assessment. Implementation status is canonical in
> `docs/ideal-state/IMPLEMENTATION.md` (tracker + slice logs); rows below
> are retained as the historical baseline.

| Requirement | Today | Source / gap |
|---|---|---|
| P2-R01 | `partial` | Attenuation is tested for creation, audience, stage and pack projection (point file §9; LIMITATIONS "Mandate pack" projections checked to narrow). Full-dimension lattice is not proven. |
| P2-R02 | `target` | The V7 standards verification corrected the design model (implicit Cartesian product of action × system); whether the shipped validator enforces pair semantics end to end is not recorded in LIMITATIONS or HLD §9, so no today label is claimed here. |
| P2-R03 | `partial` | Multiple dimensions exist in the shipped predicate set (`eq, in, max, min, window, sum_max, cosign_above` - LIMITATIONS "Mandate compiler MVP"); the full rule table is not evidenced. |
| P2-R04 | `target` | Exhaustive attenuation-table test over registered kinds is not recorded. |
| P2-R05 | `partial` | The SQLite reservation store, its gate wiring, the compiler's P2 `budgets` emission, in-flight evidence reconciliation and chain-following caps ship: `allow.caps` list entries map one-to-one, legacy `max_amount`/`monthly_spend_usd` register at the agent root `<agent_id>` (strictest amount wins) with the unkeyed reservation leaf `<agent_id>/session`, an explicit tool key outside `<agent_id>/` is refused at compile, a reload retires the caps the new chain dropped while keeping their history, and a compiled chain is denied `AT-E004` past an ancestor cap (IMPLEMENTATION P2-C/P2-D/P2-F/P2-G). Remaining: reconciliation runs at store open and by CLI, not continuously; the unresolved gauge refreshes at load/reload; the monthly `sum_max` predicate buckets only receipts reserved under the leaf; a hold with no receipt evidence needs an operator. |
| P2-R06 | `partial` | Chain verification and status-list checking ship (LIMITATIONS S2-04 "VerifyChain", status-list partial); per-hop revocation of descendants is not recorded as complete. |
| P2-R07 | `partial` | Deny on invalid/unknown arguments ships in MCP paths (LIMITATIONS "Receipted gate denials": invalid-arguments mint denial receipts); the three-valued totality is not evidenced as complete. |
| P2-R08 | `target` | The companion standards matrix reports depth cap 3 shipped; that source is outside this repo's today ledger (LIMITATIONS/HLD §9), so no today label is claimed. Cycle rejection is not recorded. |
| P2-R09 | `partial` | `VerifyChain` verifies chain and hash; full attenuation re-verification at use is not recorded as complete (LIMITATIONS S2-04 remaining items). |
| P2-R10 | `partial` | Typed predicates ship; overflow/unit behavior is not evidenced end to end. |
| P2-R11 | `target` | Property-based generator + mutation harness is not recorded as shipped. |

## P2.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Are approval obligations unioned at every hop or resolved per level? (Union is the safe semantics.) | Profile/policy | Profile specification review. |
| 2 | Reservation vs post-hoc accounting for concurrent siblings - reservation is stricter but needs the durable store. | Gate/persistence | P12 durable consumption store availability. |
| 3 | Fixed unit registry (USD minor units, seconds, bytes) or per-predicate units? | Policy/types | Cross-harness pack design. |

---
