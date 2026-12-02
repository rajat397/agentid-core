# T10 wire tools/list digest evidence

Wire-level W5 enforcement: the proxy snapshots `inputSchema` digests from
the server's `tools/list` responses, invalidates them on
`notifications/tools/list_changed`, and denies `tools/call` until a fresh
list is fetched. The existing `HandleRPC` schema/manifest drift check
(`tool_schema_digest` vs approval) remains the policy path; the wire cache
is the liveness path.

## Test

`internal/agentid/wire_tools_test.go:TestWireToolsListDigestAndListChangedInvalidation`

- Client `tools/list` id 10 forwarded; server returns v1 schema for
  `purchase`; `WireToolSchemaDigest("purchase")` cached.
- Second list id 11 with v2 schema for same tool produces a different
  digest.
- Server `notifications/tools/list_changed` invalidates cache;
  `WireToolSchemaDigest` becomes empty.
- Proxy `tools/call` without fresh list is denied with
  `tool list changed: fetch tools/list before call`.
- Fresh list re-enables calls; digest restored and `tools/call`
  forwarded.

No credential, `tools/list` names-only behavior unchanged for non-call
methods.

## GREEN

```text
$ go test ./internal/agentid -run TestWireToolsListDigestAndListChangedInvalidation -count=1
ok
$ go test ./... -count=1; go vet ./...; go build ./...; git diff --check; ./scripts/check-claims.sh
ALL CLAIMS GATES PASSED
```

## File digests

```text
02f0443dc2c1b263050efacc83769e1f301eadffc48eee9433cb580e6fd86086  internal/agentid/mcp_proxy.go
bcdf3a4b849f2e5a32637fea8168229d488a10e63fada3f9f6af325fee3304a7  internal/agentid/wire_tools_test.go
```

## Shipped behavior

- `tools/list` requests are forwarded and tracked by id; matching
  responses populate `wireSchemas[name] = DigestSHA256(CanonicalJSON(inputSchema))`.
- `notifications/tools/list_changed` clears the cache and sets `wireStale`.
- `tools/call` when stale is denied before `HandleRPC` (no receipt mints,
  no downstream call).

## Assumptions

- Client must not reuse an outstanding JSON-RPC id; duplicate use is undefined.
- Initial `tools/call` before any `tools/list` is allowed; liveness enforcement
  starts after the first successful list (see `wireSeen` gate).
- Error replies to `tools/list` leave the cache untouched; `wireStale` stays as
  before until a successful retry.
- `notifications/tools/list_changed` invalidates the cache; an in-flight list
  from before notification is treated as fresh if its reply arrives — caller
  should re-fetch after notification for strict freshness.

## Residual gaps

- No per-tool manifest digest wire handling; only `inputSchema` is
  snapshotted (manifest drift still checked via static config).
- Wire digests are not bound to receipts; only the deny path is proven.
- `pendingLists` is not TTL-evicted (bounded by client request rate).
- Adversarial review must pass before T10 is marked done.
