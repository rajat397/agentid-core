# OIDC ID-token verifier evidence

**Status:** second implemented standards slice (partial stack — see LIMITATIONS), 2026-11-30.
**Scope:** public `agentid-core` ID-token verification only. No IdP, login UX, discovery, JWKS fetch, client registration, or consent UI.

## Normative source

- OpenID Connect Core 1.0, errata set 2, 15 Dec 2023: https://openid.net/specs/openid-connect-core-1_0.html
- Sections used: §2 (ID Token) and §3.1.3.7 (ID Token Validation).

## RED first

Command:

```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go test ./internal/agentid -run 'TestVerifyIDToken' -count=1
```

Observed build failure before implementation:

```text
undefined: OIDCVerifierOptions
undefined: VerifyIDToken
FAIL github.com/rajat397/agentid-core/internal/agentid [build failed]
```

## GREEN and coverage

```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go test ./internal/agentid ./api -count=1
```

Targeted result:

```text
ok  github.com/rajat397/agentid-core/internal/agentid
ok  github.com/rajat397/agentid-core/api
```

New-file coverage:

```text
oidc.go coverage: 84/93 = 90.3%
```

## Shipped behavior

- `OIDCVerifierOptions`, `VerifiedIDToken`, and `VerifyIDToken` in `internal/agentid/oidc.go`, with public wrappers in `api/api.go`.
- ES256 compact JWS via the shared `VerifyJOSESignature`; rejects `alg=none` and other unsupported algorithms.
- Required OIDC claims: `iss`, `sub`, `aud`, `exp`, `iat`.
- `iss` must be HTTPS with host and no query/fragment; `sub` must be <=255 ASCII characters.
- `aud` must contain `ExpectedClientID`; extra audiences must be in `TrustedAudiences`.
- `azp`, when present, must equal `ExpectedClientID`.
- Nonce: matching required when expected; token nonce without expected value is rejected.
- `MaxAge` requires and checks `auth_time`; future `auth_time` rejected.
- `acr` checked against `ExpectedACR` when supplied; `acr=0` rejected as product policy.
- `amr` must be an array of strings; unknown values are preserved, not interpreted.
- `exp` must be future and `iat` must not be future.

## Negative tests

Coverage includes missing required claims, malformed issuer, over-long and non-ASCII subjects, audience mismatch/untrusted audience/azp mismatch, nonce mismatch/unverifiable nonce, missing/stale/future/extreme `auth_time`, ACR mismatch and `acr=0`, expired token, future `iat`, `alg=none`, and invalid `amr`.

## File digests

```text
61649b16030e2cd97afa14629fdb9802ce900a9ade94f98be325e5111e4cc5cd  internal/agentid/oidc.go
da54a6f052a86f9778f4a58eeb88743069d46f818a8a047d3e6d420e504efa80  internal/agentid/oidc_test.go
1801343e8f9f02153bd00e87144dd804b0448bcf23818933188de6f99e4d2d62  api/api.go
362292b8238fb53507b254ac2761d733c6bc1fb121376e8bb955dd07fb1272e1  api/oidc_test.go
```

## Residual gaps

- No IdP, login, discovery/JWKS, client registration, UserInfo, or consent UX.
- Callers supply trusted issuer keys by `kid`.
- ID Token validation proves an authentication event, not consent or tool authority; signed approvals remain the authority record.
- Adversarial review must pass before OIDC is marked done.
