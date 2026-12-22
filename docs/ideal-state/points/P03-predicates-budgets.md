<!-- Ideal-state point P3. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P3. Typed predicates and budgets are exact

**Rev 2026-12-22:** the combine rule states the empty-set deny (adversarial review finding 5).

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
// Combine: any False -> Deny; else any Indeterminate -> Deny; else non-empty and all True -> Allow; empty set -> Deny (no default allow).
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
