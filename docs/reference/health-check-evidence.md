# T2 health endpoint evidence

**Status:** done; adversarial PASS with no P0/P1. 2026-11-30.
**Scope:** `GET /healthz` liveness probe on all three served HTTP handlers. No readiness semantics, no auth, no policy evaluation.

## RED first

`internal/agentid/health_test.go` was written before implementation. Initial run failed, e.g. MCP returned 503 from the auth gate instead of a health answer:

```text
mcp: GET /healthz status = 503
```

## GREEN

`HealthCheckHandler` in `httpapi.go` answers 200 `{"status":"ok"}` on GET and 405 otherwise; wired into `NewVerificationHandler`, `NewMCPHandler` (before the auth gate), and `HTTPHookHandler`.

```text
$ go test ./internal/agentid -run 'TestHealthEndpoint|TestShadowMode|TestMCPWrapper|TestMCPProxy|TestClaudeHook' -count=1 -v
--- PASS: TestHealthEndpointIsLive
--- PASS: TestHealthEndpointRejectsNonGet
--- PASS: TestHealthEndpointRequiresExactPath
--- PASS: TestHealthEndpointIgnoresQueryString
--- PASS: TestHealthEndpointLeavesAuthGateIntact
--- PASS: TestShadowModeForwardsDeniedCallOverHTTP
--- PASS: TestShadowModeAnnotatesAllowedCall
--- PASS: TestShadowModeCountsShadowVerdictsSeparately
--- PASS: TestShadowModeSurfacesVerdictOnHook
--- PASS: TestShadowModeStillBlocksUnverdictableError
[... plus all pre-existing MCP/hook tests]
ok
$ go test ./... -count=1
ok  	github.com/rajat397/agentid-core/api
ok  	github.com/rajat397/agentid-core/integration
ok  	github.com/rajat397/agentid-core/internal/agentid
$ go vet ./... && go build ./... && git diff --check
(no output — all passed)
```
(Abbreviated transcript: per-test PASS lines for the health contract plus package-level results; no other output.)

## File digests

```text
3d0b1656481b461513a8e8b140be7a2ef081cffeff13f6e4e8f07abf985c1e18  internal/agentid/health_test.go
28544d5e36eb5ea638e572a5a435f5634ad34ebc2feaadcb22e6033aaa8298eb  internal/agentid/httpapi.go
dcb2739b1d32b801fee2fb48ecb83134cac5eb141ae3e45a3cd577e45c764243  internal/agentid/mcp.go
5715f3e3d59bfa339aefcce45972645f80a4b79d4b2bc1ba2f94ca8a20d0456a  internal/agentid/claude_hook.go
6fa87340b687881dc19a3f476345769e3c11f00deb83f215a42100d6b879c168  docs/reference/mcp-wrapper.md
c25407ac5140c36daff0a2161d43b6530531f3e6509afd0ade5b37f3899c904a  docs/reference/verification-api.md
c127f94bcb4882db57c17c04f565a976e33ad0aae43674b753289e9da2cd3b8b  docs/reference/licensing.md
```
(This block lists only files this task touched; this evidence file itself is excluded because its own hash changes on every edit. T3 shadow work lives in `shadow-mode-evidence.md` with its own digests, including `shadow_test.go` and `mcp_proxy.go`.)

## Shipped behavior

- `GET /healthz` → 200 `{"status":"ok"}` with `application/json` on MCP, verification and hook handlers.
- Any other method → 405.
- No authentication, no policy evaluation, no downstream calls, no secrets.

## Negative coverage

- No-auth probe accepted before the MCP auth gate (would otherwise 401/503).
- POST, PUT, DELETE, HEAD, OPTIONS, PATCH and TRACE rejected with 405 on all three surfaces.
- Exact `/healthz` required: `/healthz/`, `/health`, `/healthzfoo` never answer healthy; query strings still work.
- Non-health MCP paths still hit the auth gate with 503.
- JSON content-type asserted.

## Residual gaps

- Liveness only: no readiness (config loaded? keys present?) — deliberate; fail-closed startup already rejects bad config at boot.
- No latency/availability SLO; measurement remains a separate task (D14).
- Adversarial review must pass before D3 is marked done.
