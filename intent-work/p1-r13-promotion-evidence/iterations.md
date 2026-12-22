# Iterations — P1-R13 promotion evidence

## 1. RED (tests first)
- `promote_test.go` did not build: `PromotionRecord` had no `ShadowReceipts`, `ShadowWindowFrom`, `ShadowWindowTo`.
- After adding only the fields: `TestPromoteBlocksUnelapsedCanary` and `TestPromotedV1MandateStaysReadableByMonitor` failed (`mandate: unknown field "promoted" in v1 mandate`); every refusal test failed because a promotion without evidence was accepted.

## 2. GREEN (smallest implementation)
- `promote.go`: `ShadowReport` + strict parse, window validation, stage support, sink-window count, irreversible-class refusal, canary check.
- `compile.go`: three record fields; `promoted` accepted as v1 operator metadata.
- `cli.go`: promote requires and validates the report; simulate refuses irreversible classes.
- `simulate_test.go`: the shared fixture rewrites the purchase grant spend → write (shadow on spend is now refused); the refusal keeps its own test.

## 3. Mutation controls
| Rule disabled | Failing test |
|---|---|
| irreversible refusal | `TestPromoteRefusesIrreversibleEffectClasses/*` |
| count equality | `TestPromoteRefusesInvalidShadowReport` |
| stage support | `TestPromoteRefusesInvalidShadowReport` |
| canary block | `TestPromoteBlocksUnelapsedCanary` |

All restored and green.

## 4. Verification
`go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.

## 5. Measurement audit / caveats
- The report is operator-authored: the count is verified against the sink, the artifact diff and verdict delta are shape-checked only.
- The irreversible bound is on the CLI shadow/promotion path, not the runtime shadow mode per tool effect class.
