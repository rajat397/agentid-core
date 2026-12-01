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
$ go test ./internal/agentid -run 'TestHealthEndpoint' -count=1 -v
--- PASS: TestHealthEndpointIsLive
--- PASS: TestHealthEndpointRejectsNonGet
--- PASS: TestHealthEndpointRequiresExactPath
--- PASS: TestHealthEndpointIgnoresQueryString
--- PASS: TestHealthEndpointLeavesAuthGateIntact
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
70315e8b9246800fd4d120d6f5eb2171096746261f1656d2c89c7d72dbb91c08  internal/agentid/health_test.go
28544d5e36eb5ea638e572a5a435f5634ad34ebc2feaadcb22e6033aaa8298eb  internal/agentid/httpapi.go
76a07f5c2a8f87d5fb80594a911ebbb754b205e31b85e510851f52c71723b799  internal/agentid/mcp.go
82dc5befaf9ea2e37dbd79998079aa3640e4c16c8c8f8b58d6b874fbbdbe885e  internal/agentid/claude_hook.go
f407a93aa562b11110a69e7c66053665e62fb320404e8c452e8d5ac40e7fd7b3  docs/reference/mcp-wrapper.md
c25407ac5140c36daff0a2161d43b6530531f3e6509afd0ade5b37f3899c904a  docs/reference/verification-api.md
ce9c98c3e490d2da60a66894913138473ff330a3df91f73ac72aa3284658518f  docs/reference/licensing.md
```
(This block lists only files this task touched; this evidence file itself is excluded because its own hash changes on every edit.)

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
