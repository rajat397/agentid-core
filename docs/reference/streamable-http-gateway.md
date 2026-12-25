# Streamable-HTTP gateway (T12)

**Status:** shipped. Reverse-proxy front end reusing `MCPWrapper` core.
HTTP path enforced end to end. No downstream credential exposed.

## What ships

- `MCPStreamableHTTPGateway` (`internal/agentid/mcp_streamable_http.go`):
  HTTP handler wrapping one `MCPWrapper`. POST `/mcp` JSON-RPC (and
  `/mcp/`, `/`) forwarded to `wrapper.HandleRPC`; `tools/call` validated
  by `Act` before downstream; `tools/list` wire digests (T10) inside
  wrapper; `GET /healthz` unauthenticated; `/metrics` and `POST /status/push`
  authenticated; 1 MiB body cap; `Content-Type application/json`.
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

- Bearer auth: `Authorization: Bearer <token from auth-token-env>` is
  required for every non-`/healthz` route (`/mcp`, `/metrics`,
  `/status/push`); `/healthz` is exempt. If no auth token is configured the
  gateway fails closed with HTTP 503. Gateway bearer is compared with
  `subtle.ConstantTimeCompare` (same as `mcp-serve`), but this does not hide
  token length. No constant-time-length claim.
- Credentials (`credential_env`, downstream bearer) held by wrapper,
  never in `GET /v1/keys`, never echoed in response; tests assert no
  `secret-mock-token` / `MOCK_ADS_CREDENTIAL` leak.
- `SafeRedirect` refuses non-HTTPS redirect on downstream + token (loopback
  exception).

## Falsifier

- In **enforce** mode (the default for `agentid gateway`): denied
  `tools/call` reaches downstream, or allowed call reaches downstream not
  exactly once, or downstream credential appears in gateway response, or
  `/mcp` without bearer succeeds when token set, a non-`/healthz` route
  (including `/status/push`) succeeds with no auth token configured, or
  `/healthz` requires auth — `streamable_http_gateway_test.go` and
  `p4d_status_contract_test.go` attack these. Operational errors
  with no gate verdict (schema/manifest drift, missing credential,
  downstream failure, unknown tool, malformed input) are **always**
  blocked, in every mode — see `mcp-wrapper.md`.
- `mcp-serve` and `wrap` still pass unchanged.

## Shadow mode (`mode: "shadow"`)

Shadow is **record-only trial wiring**, not a hardened gateway: the
verdict is still computed and a receipt is still minted, but a denied
call is **not blocked** — it executes downstream exactly once (or is
evaluated once) and the response carries `agentid_shadow` under `_meta`.
So in shadow, **denied→1, not denied→0**. `operational errors without a
gate verdict (schema/manifest drift, missing credential, downstream
failure, unknown tool, malformed) are still blocked** (`shadow_error`),
never forwarded. Metrics `shadow_allow`/`shadow_deny`/`shadow_error` are
separate. **T12's denied→0 claim applies to enforce (default); a shadow
gateway is trial-only.** See `mcp-wrapper.md` shadow section. `agentid
gateway` inherits `mode` from `mcp.json`; it does not force enforce.
Run `agentid config check` first.

## Residuals

- Not claiming TLS termination (deployment-owned; `10.3.1` remains
  "deployment-owned" as documented), not claiming `List-Changed`
  re-broadcast from downstream, not claiming SSE streaming separate
  response channel — `mcp-serve` JSON-RPC over HTTP is the shipped
  transport. `Streamable-HTTP` name matches MCP wording; no extra SSE.
