# G7 tri-state decision semantics

**Status:** pinned in code and tests. `valid` / `indeterminate` /
`invalid` are the only outcomes; degraded attestation never becomes
`valid`.

## Rules

1. `invalid` dominates everything (`Combine` deny-overrides). A single
   invalid atom denies the action and mints a denial receipt.
2. `indeterminate` dominates absence of permit: `valid` +
   `indeterminate` yields `indeterminate` (needs human approval), never
   implicit allow.
3. `valid` only when every evaluated atom permits and no obligation is
   outstanding. No permit is implicit deny when obligations fail.
4. Degraded attestation (missing/expired attestation, unknown status,
   policy unavailable, version drift) yields `invalid` or
   `indeterminate` — never `valid`.
5. MCP surface: `invalid` and `indeterminate` both deny at the gate in
   enforce mode; `indeterminate` with an approval workflow returns an
   `approval_request_id` so a human can discharge the obligation.

## Evidence

- `combine.go` / `combine_test.go` — (1) and (2).
- `validator.go` — obligations, status/attestation, version drift.
- `mcp.go` deny path with `approval_request_id` — (5).
- `provenance_test.go`, `mcp_proxy_test.go`, `version_drift_hardfail_test.go`.

## Falsifier

Degraded attestation verified; `valid` returned with outstanding
obligation; indeterminate treated as implicit allow — `tri_state_test.go`
and existing tests attack.
