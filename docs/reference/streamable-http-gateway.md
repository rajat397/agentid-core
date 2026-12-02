# Streamable-HTTP gateway (T12)

**Status:** shipped. Reverse-proxy front end reusing `MCPWrapper` core.
HTTP path enforced end to end. No downstream credential exposed.

## What ships

- `MCPStreamableHTTPGateway` (`internal/agentid/mcp_streamable_http.go`):
  HTTP handler wrapping one `MCPWrapper`. POST `/mcp` JSON-RPC (and
  `/mcp/`, `/`) forwarded to `wrapper.HandleRPC`; `tools/call` validated
  by `Act` before downstream; `tools/list` wire digests (T10) inside
  wrapper; `GET /healthz` unauthenticated; `/metrics` authenticated;
  1 MiB body cap; `Content-Type application/json`.
- Same `SafeRedirect` HTTP client as `mcp-serve` (`mcp.go` NewMCPWrapper)
  and connector; no credential in response.
- CLI `agentid gateway --config <mcp.json> --auth-token-env <NAME> --addr
  127.0.0.1:8090 [--downstream <url>]`, analogous to `mcp-serve`, using
  `LoadMCPWrapper` + `SetAuthToken`, serving `gateway` not `NewMCPHandler`.
- `mcp-serve` unchanged; `wrap` stdio unchanged. Gateway is additive.
  `--downstream` is reserved for non-consequential reverse-proxying and
  never executes `tools/call` a second time; mapping-level downstreams
  are handled inside `MCPWrapper`.

## Security

- Bearer auth: `Authorization: Bearer <token from auth-token-env>`
  required when wrapper token set; `/healthz` exempt. Gateway bearer is
  `==` compared; `mcp-serve` uses `subtle.ConstantTimeCompare` for its
  own — porting constant-time to gateway is a follow-up. No claim of
  constant-time here.
- Credentials (`credential_env`, downstream bearer) held by wrapper,
  never in `GET /v1/keys`, never echoed in response; tests assert no
  `secret-mock-token` / `MOCK_ADS_CREDENTIAL` leak.
- `SafeRedirect` refuses non-HTTPS redirect on downstream + token (loopback
  exception).

## Falsifier

- Denied `tools/call` reaches downstream, or allowed call reaches
  downstream not exactly once, or downstream credential appears in
  gateway response, or `/mcp` without bearer succeeds when token set, or
  `/healthz` requires auth — `streamable_http_gateway_test.go` attacks.
- `mcp-serve` and `wrap` still pass unchanged.

## Residuals

- Not claiming TLS termination (deployment-owned; `10.3.1` remains
  "deployment-owned" as documented), not claiming `List-Changed`
  re-broadcast from downstream, not claiming SSE streaming separate
  response channel — `mcp-serve` JSON-RPC over HTTP is the shipped
  transport. `Streamable-HTTP` name matches MCP wording; no extra SSE.
