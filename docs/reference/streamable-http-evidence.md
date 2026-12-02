# T12 streamable-HTTP evidence

**Status:** shipped.

## RED

- `go test ./internal/agentid -run TestStreamableHTTP -count=1`:
  `undefined: NewMCPStreamableHTTPGateway` before `mcp_streamable_http.go`.

## GREEN

- `streamable_http_gateway_test.go`:
  `TestStreamableHTTPGatewayEnforcesGateEndToEnd` denied→0 downstream,
  receipted; allowed→exactly 1 downstream, receipt, no credential leak;
  `TestStreamableHTTPGatewayAuthAndHealthz` `/healthz` 200, missing auth
  401; `TestStreamableHTTPGatewayReverseProxiesDownstream` no
  `secret-mock-token`/`MOCK_ADS_CREDENTIAL` in body.
- `go test ./... -count=1`, `go vet ./...`, `go build ./...`,
  `git diff --check`, `scripts/check-claims.sh` — see parent.

## Files

- `internal/agentid/mcp_streamable_http.go`
- `internal/agentid/streamable_http_gateway_test.go`
- `internal/agentid/cli.go` `gateway`
- `docs/reference/streamable-http-gateway.md`
