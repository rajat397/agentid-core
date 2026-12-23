# P3 predicate vectors (`testdata/vectors.json` → `predicates`)

Language-neutral golden vectors for the P3 typed predicate evaluator
(`P3-R06`, `P3-R10`). Any implementation can consume them: every value is
plain JSON with an explicit tag where a type matters, and no Go type names or
internal function names appear in the data.

The Go tests read this section directly (`loadPredicateVectors` in
`internal/agentid/predicate_eval_test.go`); per-kind, per-corpus and
combination row counts are pinned in the same file, so deleting a row fails a
test instead of silently shrinking coverage. `UPDATE_GOLDEN` is not supported
here: a row change is a normative table change and the pin is updated with it.

## Schema `agentid-predicates/v1`

| Key | Meaning |
|---|---|
| `schema` | Always `agentid-predicates/v1`. |
| `description` | Human-readable summary of the section. |
| `view` | The envelope every row resolves against. Attribute values use the tagged union form `{"kind": ..., "unit": ..., "value": ...}` where a unit is part of the value; plain strings, numbers, booleans and lists are ordinary JSON values. |
| `kinds` | Object: predicate kind → array of truth-table rows. Every registered kind must be present with at least one `well-formed` and one `malformed` row; a kind without a table is a build failure. |
| `combine` | Array of `P3-R02` combination vectors. |
| `malformed_inputs` | Array of malformed-input corpus rows, grouped by `stage`. |

### A truth-table row (`kinds.<kind>[]`)

| Field | Meaning |
|---|---|
| `name` | Unique within the kind; the subtest name. |
| `class` | `well-formed` or `malformed`. Both classes are required per kind. |
| `want` | `true`, `false` or `indeterminate` - the one outcome the evaluator must return. |
| `atom` | The predicate, using the signed predicate field names. |

`atom` fields (all optional except `type`): `type` (`eq`, `in`, `max`, `min`,
`window`, `sum_max`, `cosign_above`), `path` (RFC 6901 pointer into `view`),
`value` (operand text for `eq`/`max`/`min`/`cosign_above`), `operand` (the
operand with its JSON kind, used by `eq`), `values` (the `in` candidate list),
`max` and `key` (`sum_max`), `period_seconds`, `start`, `end`, `boundary`
(`half_open` or `closed`, required by `window`), `unit` (a numeric bound's
unit), `actions` (optional action scope).

### A combination row (`combine[]`)

| Field | Meaning |
|---|---|
| `name` | Subtest name. |
| `inputs` | Array of input outcomes: `true`, `false`, `indeterminate`, or any unknown string (which must deny). An empty array is the empty-set defect. |
| `want` | The combined outcome under deny-overrides. |

### A malformed corpus row (`malformed_inputs[]`)

| Field | Meaning |
|---|---|
| `stage` | `json` (the strict JSON decoder) or `decimal` (the exact decimal parser). |
| `name` | Subtest name. |
| `document` | Stage `json`: the raw JSON text the strict decoder must refuse. |
| `input` | Stage `decimal`: the decimal spelling the exact parser must refuse. |
| `reject` | Substring the refusal error must contain (for example `PR-E002` for a duplicate key, `PR-E003` for NaN/Infinity, `PR-E001` for a non-JSON spelling). |

## What the strict JSON stage covers (`P3-R07`)

- Duplicate object keys at any depth, including a key spelled through a
  Unicode escape (`{"a":1,"\u0061":2}`), are refused with `PR-E002` - never
  last-wins.
- `NaN`, `Infinity` and `-Infinity` literals are refused (`PR-E003`).
- Trailing data after the single JSON value is refused.
- Numbers keep their exact spelling; a value the declared target type cannot
  hold exactly (an exponent or fraction for an int, an overflow, a string for a
  number) is a typed-decoding error, never a rounded value.

The decimal stage covers `NaN`, `Infinity`, `-Infinity`, hex (`0x10`),
rationals (`1/3`), a leading-dot form (`.5`) and negative zero (`-0`): none is
an exact JSON decimal spelling.
