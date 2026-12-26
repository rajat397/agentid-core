# T3 shadow-mode evidence

Shadow mode (`mode: "shadow"`) for the HTTP `mcp-serve` handler, the stdio
proxy, and the Claude hook: denied **non-S2-01** trials still execute downstream exactly
once, annotated with the would-have-been verdict, counted separately from
enforce traffic, and fail closed on any error that carries no gate verdict;
**S2-01 consequential-approval failures block downstream even in shadow.**

## RED

Each behavior below has a test in `internal/agentid/shadow_test.go` that
fails without its implementation:

- `TestShadowModeForwardsDeniedCallOverHTTP` — denied trial executes via the
  HTTP downstream and returns `agentid_shadow: {verdict: deny}` instead of an
  error. Without `withShadowVerdict`, the call is blocked.
- `TestShadowModeNeverExecutesDownstreamTwice` — proxy does not forward a
  call the gate already executed via `downstream_url`. Without the
  `DownstreamURL` guard, the tool runs twice.
- `TestShadowModeStillBlocksUnverdictableError` — unknown tool in shadow is
  blocked, not forwarded. Without the verdict requirement, it forwards.
- `TestShadowModeCountsShadowVerdictsSeparately` — `shadow_allow` /
  `shadow_deny` counters, with no leakage into `allow` / `deny`. Without the
  defer branch, denials count as enforce `deny`.
- `TestShadowModeCountsOperationalErrorsSeparately` — credential failure in
  shadow counts as `shadow_error`, never enforce `deny`. Without the
  `shadow_error` branch, it pollutes the enforce counter.
- `TestShadowModeSurfacesVerdictOnHook` — hook allows with
  `ShadowVerdict: deny` plus a shadow reason. Without the `Decide` branch,
  the verdict is lost.
- `TestShadowModeProxyPathCountsExactlyOnce` — proxy forward + annotate path
  records exactly one `shadow_allow`. Locks the no-double-count property.
- `TestEnforceModeNeverEmitsShadowCounters` — enforce traffic never emits
  `shadow_*`.
- `TestMCPProxyEvictsStalePendingEntries` (`mcp_proxy_test.go`) — pending
  entries older than the TTL are dropped on the next proxy call, so a child
  that never replies cannot grow the maps without bound. Without `evictStale`,
  the stale entry is still annotated.
- `TestShadowModeHookBlocksOperationalError` — hook fails closed
  (`Allow=false`) on a shadow operational error. Lock on existing behavior.
- `TestShadowModeHookCarriesAllowVerdict` — hook allows with
  `ShadowVerdict: allow` and no reason string. Lock on existing behavior. Locks metric separation in the other direction.

`TestShadowModeStillBlocksUnverdictableError` is vacuous for RED (unknown
tools are blocked identically in enforce mode); the RED proof for the
fail-closed proxy rule is the drift/credential class covered by
`TestShadowModeCountsOperationalErrorsSeparately` plus the guard.

## GREEN

```text
$ go test ./internal/agentid -run 'TestShadowMode|TestMCPProxy|TestMCPWrapper|TestClaudeHook' -count=1
ok
$ go test ./... -count=1
ok  	github.com/rajat397/agentid-core/api
ok  	github.com/rajat397/agentid-core/integration
ok  	github.com/rajat397/agentid-core/internal/agentid
$ go vet ./... && go build ./... && git diff --check
(no output — all passed)
```

## File digests

```text
c49b367f6aadf03dfba63a187cd89c22750fccca5f1368b296b7f0df678c1874  internal/agentid/shadow_test.go
9d6ca2f48fc229fd1efb25cc50d995c336297e0acfd7d9602bb12ab1397f6623  internal/agentid/mcp_proxy.go
070c9fa33f699f9752e2cc8ca30a6fb9752c00eab9f92b4cf878537a3c80e97f  internal/agentid/mcp_proxy_test.go
ea86d9005831b5603b0168c1d45b77e64ed115c797c50a65559952c47291c141  internal/agentid/mcp.go
5715f3e3d59bfa339aefcce45972645f80a4b79d4b2bc1ba2f94ca8a20d0456a  internal/agentid/claude_hook.go
235344a2058dc7c51e9afc772ab3afdaa025da0cbea206b75cec918be096bcf5  internal/agentid/observability.go
03323bc7e2a89c82a5fe49c8169b4fb0683ceebc4f4e6c123be0f364bc31597c  docs/reference/mcp-wrapper.md
c127f94bcb4882db57c17c04f565a976e33ad0aae43674b753289e9da2cd3b8b  docs/reference/licensing.md
```

## Shipped behavior

- Shadow allow/deny trials forward to the child (in-process, once per
  trial; no exactly-once downstream claim cross-system) and return
  `agentid_shadow: {verdict, receipt_id}` under `_meta`.
- Proxy forwards only trials with an attached gate verdict; all other errors
  (drift, missing credential, downstream failure, unknown tool, malformed
  input) are blocked.
- Proxy never forwards a call whose mapping has `downstream_url` (any mode);
  the gate response goes back to the client directly.
- Metrics: `shadow_allow`, `shadow_deny`, `shadow_error`; enforce `allow` /
  `deny` untouched by shadow traffic and vice versa.
- Hook: `HookDecision.ShadowVerdict` plus a shadow reason string on
  would-deny trials.

## Negative coverage

- Unknown tool in shadow: blocked, no forward, no receipt.
- Missing downstream credential in shadow: blocked, `shadow_error`, no forward.
- `downstream_url` mapping via proxy: single execution, annotated response,
  no child forward.
- Non-`tools/call` methods and malformed JSON pass through / fail closed
  unchanged.

## Residual gaps

- Non-object downstream results bypass `_meta` annotation on the stdio path;
  the ledger receipt row remains the audit binding.
- Mode switching on a long-lived process is restart-required.
- No latency/availability SLO for shadow annotation; measurement is a
  separate task.
- Adversarial review must pass before T3 is marked done.
