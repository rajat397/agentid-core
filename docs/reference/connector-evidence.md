# T13 real downstream connector evidence

`OAuthConnector` is a reusable transport adapter: client-credentials token
exchange, token caching until just before expiry, one refresh on 401, TLS
enforcement, and no credential value in action bodies, URLs or receipts. A
`ToolMapping.Connector` routes the gate's post-decision delivery through it,
so the same deny/allow proof now runs against a broker-backed transport.

## RED → GREEN

- `TestOAuthConnectorRefreshesAndReusesToken` RED (`undefined: NewOAuthConnector`)
  → connector with token exchange and caching; GREEN with exactly one
  exchange for two calls.
- `TestOAuthConnectorRefreshesOnUnauthorized` — the broker issues a
  distinct token per exchange; the test asserts the retry uses
  `broker-token-2`. Negative control: substituting `_, err = c.exchange(ctx)`
  turns it RED with both attempts showing `broker-token-1`; restored and
  green.
- `TestOAuthConnectorNeverLeaksSecret` — env secret is distinct from the
  agent-supplied action field; asserts the env secret is absent from config
  and canonical action, present only in the token form/header, and the
  downstream body carries the action field but not the env secret.
- `TestOAuthConnectorRefusesMissingSecret` — lock on fail-closed missing env.
- `TestOAuthConnectorRefusesInsecureBrokerURL` RED on plain HTTP →
  constructor now requires HTTPS (loopback excepted for local brokers);
  GREEN for no-URL/no-client/HTTP cases.
- `TestWrapperUsesConnectorForDownstream` RED (`Connector` field missing) →
  `ToolMapping.Connector` + `callDownstream` routing; GREEN: one delivery on
  allow, zero on over-cap.
- `FuzzConnectorCredentialHygiene` — fuzzes through the real connector
  against a local broker (fuzzed secret, amount and account), asserting no
  env-secret leak into the downstream body, canonical action, URL or error
  string. Guards skip inputs where the secret already occurs in the fuzzed
  data or the canonical JSON skeleton — those are harness coincidences with
  short byte strings, not connector leaks; NUL/invalid UTF-8 are skipped
  because they cannot be set as env values. Clean 5s run: 8,081 execs.
- `TestOAuthConnectorRefusesInsecureRedirect` (RED → `SafeRedirect`) and
  `TestWrapperRefusesInsecureDownstreamRedirect` — 307/308 redirects to
  plaintext are refused, for both the broker token form and the static
  bearer downstream; loopback remains allowed for local brokers. The
  wrapper test resolves the non-loopback redirect host to a local capture
  server; negative controls (replacing the retry token assignment, and
  removing `CheckRedirect` from the wrapper client) both turn the relevant
  tests RED. Config secret checks inspect the serializable fields directly
  because `*http.Client` with a func redirect policy cannot be JSON-marshaled.

## GREEN

(abbreviated transcript — package-level results only)

```text
$ go test ./... -count=1
ok  	github.com/rajat397/agentid-core/api
ok  	github.com/rajat397/agentid-core/integration
ok  	github.com/rajat397/agentid-core/internal/agentid
$ go vet ./... && go build ./... && git diff --check
(no output — all passed)
$ ./scripts/check-claims.sh
ALL CLAIMS GATES PASSED
```

## File digests

```text
eda798f1138d7d97846224996d2695d83ec5250672a92cf4a5526d515b4907eb  internal/agentid/connector.go
9962a34b604ca11beac6a0d9a53f88bb1e8b9f59c99b917f6de5ba795bdc12a5  internal/agentid/connector_test.go
b68358654d2173a7f55b048efe4d59edbd9fe5fee35a3b52adf570106797b3c2  internal/agentid/mcp.go
912064d86e3f7c536fbbbfe4ee41ce3d05e4f8678b5aea422f20ecb905a69526  internal/agentid/fuzz_test.go
```

## Shipped behavior

- `OAuthConnector`: client-credentials exchange, cached token with 30s
  skew, one re-exchange on 401, max 2 attempts, 64 KiB response cap,
  30s default client timeout, HTTPS-only URLs (loopback exception).
- `ToolMapping.Connector` is JSON-ignored (`json:"-"`) and not serialized
  into any config, receipt or evidence bundle.
- The gate still decides before delivery: denied calls never reach the
  connector; shadow trials still reach downstream (at most once).

## Residual gaps

- Pagination is not implemented: connector sends one canonical envelope
  per call; multi-page vendor APIs are a deployment adapter concern.
- Real vendor end-to-end (a named external service) is untested; proof is
  against a broker-backed loopback server with a real HTTP client.
- Adversarial review must pass before T13 is marked done.
