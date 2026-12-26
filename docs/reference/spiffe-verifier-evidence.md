# SPIFFE ID verifier evidence

**Status:** third implemented standards slice (partial stack — see LIMITATIONS), 2026-11-30.
**Scope:** public `agentid-core` SPIFFE ID syntax, trust-domain allowlist and actor/attestation binding verification only. No SPIRE attestation, SVID issuance, rotation or certificate-chain verification.

## Normative source

- SPIFFE Identity and Verifiable Identity Document, official SPIFFE standard: https://spiffe.io/docs/latest/spiffe-specs/spiffe-id/
- Rules used: scheme `spiffe`, non-empty lowercase trust domain, no userinfo/port/query/fragment, no percent encoding, valid path segments, length limits.

## RED first

Command:

```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go test ./internal/agentid -run 'TestParseSPIFFEID|TestVerifySPIFFEID' -count=1
```

Observed build failure before implementation:

```text
undefined: ParseSPIFFEID
undefined: VerifySPIFFEID
undefined: VerifySPIFFEIDBinding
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
spiffe.go coverage: 57/60 = 95.0%
```

## Shipped behavior

- `SPIFFEID`, `ParseSPIFFEID`, `VerifySPIFFEID`, and `VerifySPIFFEIDBinding` in `internal/agentid/spiffe.go`, with public wrappers in `api/api.go`.
- Enforces scheme, trust domain, userinfo/port/query/fragment, percent-encoding and path-segment rules from the SPIFFE standard.
- Enforces 2048-byte ID limit and 255-byte trust-domain limit.
- Requires a non-empty trust-domain allowlist and exact match.
- Binding verification requires actor and attestation SPIFFE IDs to be individually valid, allowed, and byte-for-byte equal.

## Negative tests

Coverage includes wrong scheme, empty trust domain, userinfo, port, query, fragment, uppercase trust domain, invalid trust-domain characters, percent encoding, empty path segment, relative path segment, trailing slash, over-long trust domain and ID, disallowed trust domain, empty allowlist, binding mismatch and invalid attestation ID.

## File digests

```text
7aa053b68930e75ea84a45fbd3c71295bbee0961f0efcb21a7d8a5e019006c13  internal/agentid/spiffe.go
b91ca075c2fdfc12bf35c222662cb5713b408bd83f20b328372b2b9aeafa43ee  internal/agentid/spiffe_test.go
f7fb0daa66703f6c9db0297f0826926268626e27f2b66f460495d43d9254a2ee  api/api.go
4c2a8e7045361df3667db00a1e81b51732fa189ab711691d2e0a85cc84c9336f  api/spiffe_test.go
```

## Residual gaps

- Deliberate strict reading: trust domain must be lowercase; SPIFFE ID spec §2.4's case-insensitive parsing is not accepted. This is fail-closed but may reject valid IDs from other implementations.
- No SPIRE server/agent, workload attestation, SVID issuance, rotation, revocation, or trust-bundle verification.
- No X.509-SVID or JWT-SVID verification yet.
- This slice verifies identifiers and binding; it does not by itself prove workload attestation.
- Adversarial review must pass before SPIFFE is marked done.
