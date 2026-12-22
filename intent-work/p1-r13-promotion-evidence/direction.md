# Direction — P1-R13 promotion evidence

## Intent
The literal ask is "enforce promotion evidence". The real intent is that a promoted mandate version cannot exist without a referenced, verifiable shadow basis, and that the shadow step never touches an irreversible effect class (P8-R06, conflict C1). The promotion record is the durable proof, so every field it claims must be either checked against the chain-verified sink or refused.

## Chosen approach
- A strict JSON shadow report (`schema_version 1`, `stage`, closed `window`, `receipts`, `artifact_diff`, `verdict_delta`) is required for `receipts promote`.
- The report's receipt count must equal the chain-verified sink receipts inside its window; the record stores the report SHA-256, the window and the count.
- The report stage must cover the mandate's `stage_ceiling` (no ceiling ⇒ side_effect, fail closed).
- spend/delete/deploy/privilege/export refuse both `receipts simulate` (the shadow step) and `receipts promote`.
- An unelapsed or malformed canary window on the input mandate blocks promotion; `promoted` is readable on v1 mandates.

## Rejected
- Trusting an operator-typed receipt count without a sink check: the count would be a claim, not evidence.
- Refusing irreversible classes inside `compile`: a spend mandate is valid authority; only the shadow/promotion step is forbidden.
- Emitting the report from `receipts simulate`: useful, but the task's smallest complete change is the gate and the bound; recorded as not done.

## Acceptance criteria (all met unless noted)
- [x] promotion without a shadow report refused (exit 2, clear error)
- [x] matching report + receipt count accepted and referenced in the record
- [x] mismatched count, open window, unsupported stage, malformed report refused
- [x] all five irreversible effect classes refused for promote and simulate
- [x] unelapsed canary blocks promotion; elapsed canary accepted
- [x] promoted v1 mandate readable by `receipts monitor`
- [x] `go test ./...` green; vet clean; gofmt empty
- [ ] `receipts simulate` emits the report (deferred, recorded)
