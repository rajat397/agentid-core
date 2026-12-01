# T3 shadow-mode evidence

Shadow mode (`mode: "shadow"`) for the HTTP `mcp-serve` handler, the stdio
proxy, and the Claude hook: denied trials still execute downstream exactly
once, annotated with the would-have-been verdict, counted separately from
enforce traffic, and fail closed on any error that carries no gate verdict.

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
  `shadow_*`. Locks metric separation in the other direction.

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
48e4eb32154b8742234ab763bbc9b5d445c1c2806d7750aac5eff1315f67d4c1  internal/agentid/shadow_test.go
314848a6ca3ed96ba436f412fbf66bb98fadac7fb9195803c916c3d8e62ab30f  internal/agentid/mcp_proxy.go
dcb2739b1d32b801fee2fb48ecb83134cac5eb141ae3e45a3cd577e45c764243  internal/agentid/mcp.go
5715f3e3d59bfa339aefcce45972645f80a4b79d4b2bc1ba2f94ca8a20d0456a  internal/agentid/claude_hook.go
235344a2058dc7c51e9afc772ab3afdaa025da0cbea206b75cec918be096bcf5  internal/agentid/observability.go
6fa87340b687881dc19a3f476345769e3c11f00deb83f215a42100d6b879c168  docs/reference/mcp-wrapper.md
c127f94bcb4882db57c17c04f565a976e33ad0aae43674b753289e9da2cd3b8b  docs/reference/licensing.md
```

## Shipped behavior

- Shadow allow/deny trials execute downstream exactly once and return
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
