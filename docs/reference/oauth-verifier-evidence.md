# OAuth 2.1 / RFC 8693 verifier evidence

**Status:** first implemented standards slice (partial stack — see LIMITATIONS), 2026-11-30.
**Scope:** public `agentid-core` verifier/wire slice only. No authorization server, token endpoint, IdP, JWKS discovery, DPoP, mTLS or `at+jwt` issuer.

## Normative sources

- RFC 8693, "OAuth 2.0 Token Exchange", Standards Track, January 2020: https://www.rfc-editor.org/rfc/rfc8693.txt
- RFC 7515, "JSON Web Signature", Appendix A.3 ES256 vector: https://www.rfc-editor.org/rfc/rfc7515.txt
- `draft-ietf-oauth-v2-1-17`, "The OAuth 2.1 Authorization Framework", 31 Oct 2026: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-17
- Local verified notes: `verification-log.md` §V7.1 and §V7.2.

## RED first

Command:

```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go test ./internal/agentid -run 'TestVerifyTokenExchange' -count=1
```

Observed build failure before implementation:

```text
undefined: TokenExchangeRequest
undefined: TokenExchangeGrantType
undefined: TokenTypeJWT
undefined: VerifyTokenExchange
FAIL github.com/rajat397/agentid-core/internal/agentid [build failed]
```

This proves the RFC 8693 verifier tests preceded the implementation.

## GREEN and full checks

```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go test ./... -count=1
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go vet ./...
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go build ./...
git diff --check
```

All passed.

New-file coverage:

```text
oauth_token_exchange.go coverage: 169/178 = 94.9%
```

## Interop and adversarial fixes

- `VerifyJWT` uses JOSE raw `R || S` via `VerifyJOSESignature`, not ASN.1 DER. Product signatures and `statuslist+jwt` keep their DER formats.
- RFC 7515 Appendix A.3's published ES256 vector verifies.
- `VerifyJWT` rejects legacy DER-signed JWTs.
- Empty `act` (`null`, `{}`) returns an error instead of panicking.
- `nbf` and `iat` are optional when absent; when present they are validated.
- `iss` and `sub` are optional for generic JWT validation but required for token exchange identity.
- `may_act` may identify an actor by `sub` alone; an `iss` is checked when present.
- Either `audience` or `resource` may name the expected target; an explicit target is still required by product policy.
- Temporal claims inside `act`/`may_act` are rejected; chain depth cap of 3 is our documented extension.

## Negative tests

The targeted suite proves fail-closed behavior for audience/target mismatch, expiry, `alg=none`, forged signature, DER signature, missing actor type, orphan actor type, `may_act` mismatch, nested actor as authority, temporal actor claims, empty `act`, over-deep chain, unsupported grant/token types, invalid resource URI, malformed JWT structure, unknown/nil key, missing/invalid claims, future `nbf`/`iat`, and invalid audience shapes.

## File digests

```text
2753efd7aa777b60e7d27551bda2855665d6d1cb2dbbf99594e2fac0620c8faa  internal/agentid/oauth_token_exchange.go
a8b549dca378f241c294975f5fda71a3efa104e586098a91ff419e8b12988178  internal/agentid/oauth_token_exchange_test.go
877e9d8df475ecefb3fd3bdde470b86b5f98a1e53cd2c90cf6f9ab0551f490b4  internal/agentid/keys.go
6845201f5a1704431646a9d39470434cc26975ad28e48fc0491fb1a2c123c2b6  api/api.go
a582f57462a564d508c92542b07d861fd0463b68a7caccded39a90b68e7f9e21  api/oauth_test.go
```

## Residual gaps

- No token endpoint, authorization server, client registration, JWKS discovery, `at+jwt` issuance, DPoP, mTLS, or OIDC flow.
- Callers supply trusted public keys by `kid`; there is no network key discovery.
- This slice verifies wire artifacts. It does not replace the signed delegation record as the source of product constraints.
- Adversarial review must pass before the standard is marked done in the roadmap.
