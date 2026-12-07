# Research plan — S2-04 remaining (2026-12-07)

## Intent
- Literal keywords: S2-04 remaining; no push; full correctness; integration; can close all `NOT`? `CMS` external TSA? no network; honest.
- Real intent: finish remaining S2-04 signed-schema work safely; run full + integration tests; honestly report which `NOT` markers can/cannot close, especially external CMS TSA with no network.
- Derived keywords: signed Body; id==Hash(Body-without-id); full digest; signature_alg; system; nonce; issued_at; MaxClockSkew; timeLayout fractional; TotalFor; envelope_digest recompute; approval*; approver; approval_id; approval_digest; downstream_status; VerifyChain; VerifyHashes; VerifyReceiptExternal; CMS; RFC3161; external TSA; own-mock; offline; schema-v2; S2-18 time; S2-03 downstream; S2-05 approval evidence; exactly-once.
- Assumptions: `/home/rajat/agentid-core`; HEAD `2a178fb`; baseline `go test ./... -count=1` GREEN; pre-existing uncommitted changes (LIMITATIONS/ledger/types/fixtures + flow.go dup) not mine, untouched; no `task` tool; no network; no push. S2-04 scope per `agent-identity` roadmap F11.
- Load-bearing unknowns resolved by reading code; NOT closing schema-changing items without confirmed schema-v2 + key ownership.

## Items
| ID | Question | Limiting factor? | Status |
|----|----------|------------------|--------|
| 1 | Which `NOT`s in S2-04 LIMITATIONS are actually still open in code? | Y | verified against types.go/ledger.go/httpapi.go/anchor.go/profile.go |
| 2 | Can `VerifyChain` verify `id` + `signature_alg` offline without schema change? | Y | closed (TDD) |
| 3 | Can `MaxClockSkew`/`issued_at` time policy close? | Y | NO offline w/o policy + S2-18; `timeLayout` no fractional; `TotalFor` string-compare |
| 4 | Can `envelope_digest` be recomputed from receipt + in signed Body? | Y | NO w/o schema-v2 + retained original action/envelope attributes |
| 5 | Can `approval*`/`downstream_status` extra signing close? | Y | NO w/o schema-v2; approval durable = S2-05; downstream = S2-03 |
| 6 | `CMS` external TSA? no network | Y | NO; own-mock `demo-anchor` not real external TSA; CMS chain-of-trust = external openssl + real TSA + trust root; `DefaultTSA` network |
| 7 | full + integration tests | N | `go test ./...` + `go vet` + `go test ./integration` GREEN |
