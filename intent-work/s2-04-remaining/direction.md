# Direction — S2-04 remaining

## Chosen approach
Minimal offline, non-schema-changing hardening + honest residual NOT list. No push. No schema-v2. No fixture re-sign. No new dependency. No network.

## Implemented (TDD RED→GREEN)
- `VerifyChain` + `VerifyHashes`: `id==rcp_+Hash(Body-without-id)` full digest; missing/wrong id fails. (`checkReceiptID`)
- `VerifyChain`: `signature_alg` non-empty + `==signature.alg` for PRIMARY signature. Additional dual-sig algs (e.g. ML-DSA-65) unaffected. Proven: signature valid + signed `signature_alg` mismatch is rejected only by explicit check.
- Tests `internal/agentid/s2_04_remaining_test.go`. Baseline + full `go test ./...`, `go vet ./...`, `go test ./integration/...` GREEN. `check-claims` + `check-limitations` GREEN.
- LIMITATIONS S2-04 updated honestly (closed vs remaining).

## NOT closed (honest hard limits)
- `MaxClockSkew`/`issued_at` time policy; fractional `timeLayout`; `TotalFor` robust time (S2-18; policy; risk to signed bytes).
- `envelope_digest` in signed Body + recompute from receipt (schema-v2 + retained original action/envelope; approvals already recompute).
- `approver`,`approval_id`,`approval_digest`,`downstream_status` extra signing (schema-v2; S2-05 approval durable evidence; S2-03 downstream; no exactly-once).
- `system`/`nonce` separate re-verification (they're inside signed Body; nothing extra needed for signature integrity; not a separate check added).
- `CMS` external TSA trust root offline / no network; own-mock `demo-anchor` != real external TSA; CMS chain-of-trust = external openssl + real TSA; NOT S2-04 core.
- NOT full S2-04; NOT exactly-once.

## Rejected
- id inside Body + id==Hash(Body) (circular).
- schema-v2 + re-sign historical evidence without explicit scope + key ownership.
- claiming external CMS TSA verification offline.

## Acceptance (this slice)
1. `id` integrity verified in `VerifyChain`+`VerifyHashes`. 
2. `signature_alg` verified in `VerifyChain`. 
3. full + integration green; claims/limitations green. 
4. Honest residual NOTs documented; CMS external TSA NOT closed; no push.
