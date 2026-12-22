# Iterations - P1-c

## Pass 1 - RED
- `bundle_widening_gate_test.go`: failed with `compile: unknown argument "--bundle-signer"`.
- `deployment_lineage_test.go`: build failed (`equalProvenanceValues`, `checkLineagePresent`, `checkLineageAgainstBundle` undefined).

## Pass 2 - first GREEN attempt
- Added `BundlePolicy.Widening`, gate dual-sign re-check, `--bundle-signer`, mcp.json lineage.
- Failure: widening compile rejected with `bundle digest mismatch` - the gate rebuilds the signed body from artifacts, and the outer `widening` copy had been removed. Fix: keep the outer `widening: true` copy (exception-only, like `installable`); the signed body still commits it.

## Pass 3 - GREEN
- `go test ./internal/agentid -run '...widening|lineage...'` passes.
- `go test ./... -count=1` passes (all packages).
- `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.

## Measurement audit (mutation controls)
- With `if policy.Widening` forced false: both gate refusals load -> the test measures the gate check, not the fixture.
- With the lineage presence check disabled: a missing mandate digest loads to a bundle digest mismatch instead of a lineage refusal -> the presence check has an effect. (Missing index/version are still caught by the staleness comparison, which is why only that subtest flips.)
