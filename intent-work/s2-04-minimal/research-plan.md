# Research plan — S2-04 minimal signed receipt fields

## Intent
- Literal keywords: S2-04; F11; signed receipt fields; signed `Body`; `id`; `issued_at`; `signature_alg`; `system`; `nonce`; `envelope_digest`; `TotalFor`; `timeLayout`; `MaxClockSkew`; `VerifyChain`; `VerifyReceiptExternal`; can't break tests; highest value minimal.
- Real intent: pick the smallest change that closes the most F11 exposure without breaking `go test ./...`. Answer "highest value minimal?" not implement.
- Derived keywords: tamper-evidence; canonical JSON; hash chain; `id==Hash(Body)`; full digest vs `[:16]`; `issued_at` freshness; clock skew; robust time parse; envelope digest recomputation; `EnvelopeDigest`; `BuildEnvelope`; reserved keys; `rcp_`; `signature.alg` vs `signature_alg`; `ES256`; `ML-DSA-65`; `DualSign`; `PQSigner`; `appendDownstreamResult`; `allowed_pending`; test vectors `testdata/vectors.json`; `httpapi` `receipt_id`.
- Assumptions: project `/home/rajat/agentid-core`; roadmap `/home/rajat/agent-identity/intent-work/brutal-review/stage-2-roadmap.md` S2-04/F11; source `internal/agentid/types.go`, `ledger.go`, `flow.go`, `envelope.go`, `httpapi.go`, `pq.go`, `profile.go`. Baseline `go test ./... -count=1` GREEN. No web research needed (local code question). User asks recommendation, not implementation.

## Items
| ID | Question | Keywords | Limiting factor? | Status |
|----|----------|----------|------------------|--------|
| 1 | What does `Body()` sign today? | `Receipt.Body`, canonical JSON, excluded fields | Y | done: `types.go:101-113`; excludes id/issued_at/signature_alg/system/nonce/... |
| 2 | Which fields exist on `Receipt` but are unsigned? | `Receipt`, `ToMap`, `ReceiptFromMap` | Y | done: id, issued_at, signature_alg; no system/nonce |
| 3 | `id`: truncation + verification + self-reference | `rcp_`, `[:16]`, `id==Hash(Body)`, `httpapi receipt_id` | Y | done: `ledger.go:49` `[:16]`; `VerifyChain` no id check; `httpapi.go:124` `[:16]`; `id` in Body + `id==Hash(Body)` self-referential; signing happens before `ledger.Append` assigns id (`flow.go`) |
| 4 | `issued_at`: signed? checked? parse? `TotalFor`? | `timeLayout`, `MaxClockSkew`, `issued_at`, `TotalFor`, fractional | Y | done: `timeLayout="2006-01-02T15:04:05Z"` no fractional; not in Body; `MaxClockSkew` profile field default 30 unused; `TotalFor` `receipt.IssuedAt < periodStart` string; `issued_at<=now` not checked for receipts |
| 5 | `signature_alg`: checked? | `signature_alg`, `signature.alg`, `VerifySignature` | N | done: top-level `signature_alg` not in Body; verify uses `signature.Alg`; `signature_alg="ES256"` |
| 6 | `system`+`nonce`: stored? signed? | `Envelope`, `BuildEnvelope`, reserved keys, `nonce` | Y | done: envelope has system+nonce; Receipt has neither; nonce reserved (not in attributes); `mcp.go` generates action nonce |
| 7 | `envelope_digest` recomputable? | `EnvelopeDigest`, `decision.envelope_digest`, reserved keys, `personal_data_refs`, `httpapi` len 64 | Y | done: `flow.go` stores `decision.envelope_digest=EnvelopeDigest(action)`; receipt not retain `system`/`nonce`/original request; `resource.attributes` mutated (`personal_data_refs`, amount/currency); can't recompute from receipt today |
| 8 | can't break tests constraint | `httpapi`, `testdata/vectors.json`, `VerifyChain`, sign order | Y | done: baseline green; `httpapi` `id==rcp_+bodyHash[:16]`; `TestPythonSignatureVerifiesInGo`; `TestDecisionVectors`; signing `receipt.Body()` before `ledger.Append` id assignment; adding Body fields + changing id breaks tests/data unless updated |
