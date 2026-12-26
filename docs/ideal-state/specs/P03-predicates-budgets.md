<!-- Normative spec P3. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P3. Typed predicates and budgets are exact

**Rev 2026-12-22:** the empty predicate set is stated as deny in the combination rule, matching its vector; the SHOULD R10 has its §8 vector row (adversarial review findings 5, 20).

**Rev 2026-12-22 (round 2):** R02 now states that the permission match is one element of the combined predicate set, so empty-set deny applies only when no permission matched and a bare grant allows (re-review N1).

**Rev 2026-12-22 (round 3):** R02 states that the combined set is never empty once the permission match is an element; the empty-set deny is retained only as a defensive rule for an implementation defect (pass-3 P3-10).

**Rev 2026-12-24 (round 4, founder decision):** `set` and `bool` are equality-only types. R04 no longer claims a total order for every type: an order is defined for `int`, `decimal` (money in minor units), `time` and `string`; an ordering comparison against a `set` or a `bool` is Indeterminate, never an invented order. `amount`+`currency` envelope attributes are synthesized into the tagged minor-unit money value at the envelope boundary (R01); ambiguous amounts are Indeterminate/denied (R04/R07). Production consequential spend requires a durable budget store (R08).

**Impact:** supporting (load-bearing for P2 and P11). **Invariants touched:** I2, I7.

## P3.1 Scope and conformance target

This point governs constraint evaluation: the typed value model, three-valued combination, budget consumption, and the parser strictness that evaluation depends on. It does not govern the attenuation of predicates across hops (P2) or the verdict vocabulary (P11).

Conformers: the **decision core** (gate evaluator), the **budget store**, and any **predicate library** extension.

## P3.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P3-R01 | MUST | Every constraint MUST be a typed predicate evaluated against the envelope, over a tagged value union with no implicit conversion between kinds. | I2 | T-P3-R01 | §B P3 §3 |
| P3-R02 | MUST | Predicate combination MUST be deny-overrides over three-valued logic: any False ⇒ deny; else any Indeterminate ⇒ deny; else all True ⇒ allow. The permission match is one element of the combined set (P11-R02): an exact grant match is True, a non-match is False. Because that element is always present, the combined set is never empty; if an implementation ever combines an empty set it MUST deny - that is a defect, never an allow - and there is no boolean default. Consequently a bare grant with no predicates allows (its combined set is the single True permission-match element), while a request with no matching permission always denies. | I7 | T-P3-R02 | §B P3 §3 |
| P3-R03 | MUST | A string MUST NOT satisfy a numeric bound; a value with unit X MUST NOT compare to unit Y; comparison across kinds MUST be Indeterminate. | I7 | T-P3-R03 | §B P3 §4 |
| P3-R04 | MUST | An order MUST be defined for the ordered types: int and decimal compare in their exact rational order, money in integer minor units with an explicit currency (an `amount`+`currency` envelope pair is synthesized into that tagged value at the envelope boundary; a fractional-minor-unit, unknown-currency or otherwise unrepresentable amount is Indeterminate, never rounded or guessed); time normalized to UTC with a skew policy; string lexically. `set` and `bool` are equality-only types: they have equality and NO order, and an ordering comparison (`max`/`min`/bound) against them is Indeterminate. A naive time is Indeterminate. | I7 | T-P3-R04 | §B P3 §4 |
| P3-R05 | MUST | Budget consumption MUST be idempotent per action nonce and atomic across ancestor keys; a budget token is single-use and bound to the envelope digest. | I2 | T-P3-R05 | §B P3 §3 |
| P3-R06 | MUST | Every predicate kind MUST have a truth table covering well-formed and malformed inputs, and a predicate kind without one MUST fail the build. | I7 | T-P3-R06 | §B P3 §4 |
| P3-R07 | MUST | Parsers MUST reject duplicate JSON object keys (never last-wins), NaN and Infinity in decimals, and any value that cannot be represented exactly in the declared type. | I7 | T-P3-R07 | §B P3 §6 |
| P3-R08 | MUST | If the budget store is unavailable, consequential actions MUST be denied (fail closed); reads MAY proceed only as the mandate's read policy explicitly allows, and that policy MUST NOT reach a consequential effect. Production consequential spend REQUIRES a durable budget store: a spend-capable production gate (chain budget caps, a `sum_max` predicate, or a budget-key tool) configured without one MUST fail closed (at load, and again at decision time for an actual spend) rather than silently rely on predicates alone. | I7 | T-P3-R08 | §B P3 §5 |
| P3-R09 | MUST | Time-window evaluation MUST follow an explicitly declared boundary convention (half-open `[from, until)` recommended) in UTC; if the convention is not declared, the result MUST be Indeterminate. | I7 | T-P3-R09 | §B P3 §10 |
| P3-R10 | SHOULD | The truth tables and malformed-input corpus SHOULD be published as language-neutral golden vectors consumable by any future implementation. | I6 | T-P3-R10 | §B P3 §8 |

## P3.3 Data model

```text
AttributeValue (tagged union - exactly one payload set)
  kind  enum REQUIRED  string | int | decimal | bool | time | set
  unit  string CONDITIONAL  REQUIRED for decimal ("USD-minor", "s", "B", ...); forbidden for bool/time
  payload  depends on kind

TypedPredicate
  kind  enum REQUIRED  eq | in | max | min | window | sum_max | cosign_above
  field string REQUIRED  envelope path
  operand AttributeValue REQUIRED
  budget_key string CONDITIONAL  REQUIRED for sum_max

EvalResult = False | True | Indeterminate(reason)

Budget token
  key digest | amount | unit | envelope_digest | nonce | ttl | state
```

Evaluation is total: for every (predicate, envelope) pair it returns exactly one EvalResult, including on malformed input. `bool` and `set` have equality only (R04): `eq`/`in` over them decide by value/membership, and any ordering predicate over them is Indeterminate.

## P3.4 State machines

Budget token lifecycle (the only stateful object in this point):

| State | Event | Guard | Next |
|---|---|---|---|
| `reserved` | commit | envelope digest matches; token unused | `committed` (terminal) |
| `reserved` | release | operator/rollback | `released` (terminal) |
| `reserved` | ttl elapse | no commit occurred | `released` (never auto-commit) |
| `committed` | any | - | rejected (single use) |

Evaluation pipeline: `received → parsed → typed → evaluated → combined → verdict`. A failure at any stage yields `Indeterminate(reason)` and the combination rule turns that into deny. There is no stage that yields allow on failure.

## P3.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `PR-E001` | malformed attribute / predicate JSON | Indeterminate ⇒ deny |
| `PR-E002` | duplicate JSON key | Indeterminate ⇒ deny |
| `PR-E003` | NaN / Infinity / non-finite decimal | Indeterminate ⇒ deny |
| `PR-E004` | unit mismatch or cross-kind comparison | Indeterminate ⇒ deny |
| `PR-E005` | checked-arithmetic overflow | Indeterminate ⇒ deny |
| `PR-E006` | budget store unavailable | deny consequential |
| `PR-E007` | budget double-spend (lost race) | deny losing request |
| `PR-E008` | required attribute missing from envelope | Indeterminate ⇒ deny |
| `PR-E009` | undeclared window convention | Indeterminate ⇒ deny |

No error maps to allow.

## P3.6 Security considerations

Mitigated: type confusion, unit confusion, overflow, NaN-like values, unicode homoglyph keys (keys are compared exactly as canonical bytes; the envelope canonicalization P10 detects duplicate logical keys), duplicate JSON keys, budget double-spend.

Not mitigated: a predicate author writing the wrong bound (policy correctness is P1/P11), a compromised budget store (P19), and side channels from evaluation timing (target; not claimed).

## P3.7 Privacy considerations

Attribute values can be sensitive (amounts, identifiers, resource names). Receipts MUST store digests and references, not raw attribute values (P13). Truth-table vectors in the public corpus MUST use synthetic values only. Budget keys MUST be opaque identifiers, not personal data (P2).

## P3.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Each kind evaluates over a matching envelope value. | A float where an int is declared is not coerced; it is Indeterminate. | A JSON number `1e3` against an int operand is rejected, not silently 1000. |
| R02 | One False among Trues ⇒ deny; one Indeterminate among Trues ⇒ deny; all True ⇒ allow; a bare grant with no predicates ⇒ allow (the permission match is the one True element, P1-R03 vector). | An implementation with "default True" is caught by a no-predicates, no-matching-permission case that must deny (no allow by default). | False + Indeterminate ⇒ deny (never "Indeterminate wins as allow"); an all-True predicate set with no matching grant denies (the permission-match element is False); an implementation that treats an empty combined set as allow is caught by the defensive empty-set rule. |
| R03 | `500` int satisfies `max 500`. | `"500"` string against `max 500` must be Indeterminate, never True. | `"USD-minor"` amount compared to `"USD"` unit is Indeterminate. |
| R04 | UTC times compare correctly across offsets; `amount`+`currency` synthesizes to tagged minor-unit money and compares in minor units. | A naive timestamp is Indeterminate; `max`/`min` over a `bool` or a `set` is Indeterminate (equality only, no order). | A time exactly at the skew boundary is decided by the declared policy, not by host clock; a fractional-minor-unit or unknown-currency amount is denied at the envelope boundary, never rounded. |
| R05 | Same nonce consumed twice: second is rejected. | A non-atomic reserve allows two concurrent spends; test with N parallel reservations. | A token replayed against a different envelope digest is rejected. |
| R06 | Table-driven test enumerates every registered kind and asserts a truth table exists. | A new kind added without a table fails the build. | A kind present in the registry but unreachable through the parser still needs a table. |
| R07 | Strict parser accepts well-formed input. | `{"a":1,"a":2}` is rejected, not last-wins. | `NaN`, `Infinity`, `-0` in a decimal are rejected. |
| R08 | Store down ⇒ consequential denied with receipt. | A store-down path that allows is caught. | Store down for a read under an explicit read policy still cannot reach a consequential effect. |
| R09 | Half-open window: `from` inclusive, `until` exclusive, in UTC. | An undeclared convention yields Indeterminate. | A boundary time exactly at `until` is denied (half-open), not allowed. |
| R10 | Published golden vectors are consumed by an independent runner and agree with the truth tables. | A vector file that disagrees with the normative table fails. | A vector for an unregistered kind is rejected, not silently skipped. |

## P3.9 Conformance profile

`agentid-conformance/P3/v1-core`: P3-R01..R09. `v1-full`: adds R10. An implementation may claim P3 only with truth tables per kind; a partial predicate set is allowed if the unregistered kinds are refused (P2-R04) rather than defaulted.

## P3.10 Today vs target

> **Superseded (2026-12-26):** this table is the 2026-12-22 design-time
> assessment. Implementation status is canonical in
> `docs/ideal-state/IMPLEMENTATION.md` (tracker + slice logs); rows below
> are retained as the historical baseline.

| Requirement | Today | Source / gap |
|---|---|---|
| P3-R01 | `shipped` | Typed predicates (`eq, in, max, min, window, sum_max, cosign_above`) ship in the decision core (point file §9; LIMITATIONS "Mandate compiler MVP"). |
| P3-R02 | `partial` | Deny-overrides is the validator's fail-closed combining (HLD §9: routed MCP paths fail closed); three-valued totality across all paths is not evidenced. |
| P3-R03 | `partial` | Typed values ship; the no-coercion guarantee is not evidenced exhaustively. |
| P3-R04 | `partial` | Time is seconds-only with no fractional and `TotalFor` is string-typed (LIMITATIONS "MaxClockSkew, issued_at, TotalFor, time" - not checked, not robust); full total order is target. |
| P3-R05 | `partial` | Replay markers and durable stores are separate namespaces; `Ledger.ConsumeApproval` is atomic in-memory, a nil ledger disables replay, and the durable store is not crash-absolute (LIMITATIONS F2). Idempotence per nonce and ancestor-atomicity is not complete. |
| P3-R06 | `target` | No build-time truth-table completeness gate recorded. |
| P3-R07 | `partial` | Strict decoding exists in several surfaces (e.g. template strict decoding, TOML duplicate rejection - LIMITATIONS); duplicate-key rejection across all parsers is not proven. |
| P3-R08 | `partial` | Fail-closed on policy unavailable ships (LIMITATIONS F1 scope; control-plane client MaxAge rule); budget-store-specific behavior is not recorded. |
| P3-R09 | `target` | Window boundary convention is an open question (point file §10); not pinned. |
| P3-R10 | `target` | No published language-neutral vector suite (LIMITATIONS: Go-only; no second-language verifier). |

## P3.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Exact unit registry contents and who governs additions. | Policy/types | Cross-harness pack design (P2 open q3). |
| 2 | Does a budget reservation survive gate restart? | Gate/persistence | Durable consumption store (P12). |
| 3 | Are `window` boundaries half-open, and in which timezone? | Profile | Profile specification review; this spec requires only that the convention be declared. |

---
