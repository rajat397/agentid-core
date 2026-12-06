# Findings — S2-04 (F11) minimal slice

Source local `agentid-core`. Baseline `go test ./... -count=1` GREEN (go1.27.0). Confidence high (read source).

## Current signed payload
`Receipt.Body()` (`types.go:101-113`) signs only: `action`,`action_type`,`actor`,`decision`,`delegation_id`,`fleet`,`outcome`,`prev_hash`,`resource`. `Hash()`=`DigestSHA256(CanonicalJSON(Body()))`. Signatures `VerifySignature(alg, material, Body(), value)`.

Excluded although stored: `id`,`issued_at`,`signature_alg`. Not stored on Receipt at all: `system`,`nonce`. `ToMap()` emits `id`,`issued_at`,`signature_alg` but not `system`,`nonce`.

## id
- `ledger.Append`: if `id==""`, `id="rcp_"+DigestSHA256(CanonicalJSON(Body()))[:16]` — truncated `[:16]`, not full digest. `id` not in `Body`.
- `VerifyChain`/`VerifyHashes`: do NOT verify `id`. `VerifyReceiptExternal` (`httpapi.go:124`) DOES `id=="rcp_"+bodyHash[:16]`.
- `id` assigned AFTER signing in `Act` (`flow.go`: `Signer.Sign(receipt.Body())` then `ledger.Append`). 
- F11 says `Body` include `id` + verify `id==Hash(Body)`. Literal `id` in `Body` + `id==Hash(Body)` is self-referential/impossible. `id==Hash(Body-without-id)` + body signed already protects `id`; simpler.
- NOTE `httpapi` uses `bodyHash[:16]`; bodyHash len 64; safe but truncated.

## issued_at
- `timeLayout="2006-01-02T15:04:05Z"` no fractional. Receipts `time.Now().UTC().Format(timeLayout)`. S2-18 says `timeLayout` fractional.
- `issued_at` NOT in `Body` → unsigned/tamperable.
- No `issued_at<=now`, no `not_before`, `MaxClockSkew` profile field default 30 but NOT applied; `issued_at` check absent. (S2-18 separate.)
- `TotalFor` (`ledger.go:159`): `receipt.IssuedAt < periodStart` string compare; `timeLayout` no fractional; invalid `issued_at` silently NOT skipped (no parse). S2-04 says `TotalFor` robust time parse; F11 `TotalFor issued_at`.
- If `issued_at` checked but unsigned, tamper `issued_at` still passes.

## signature_alg
- `signature_alg` top-level NOT in `Body`; `VerifyChain` uses `signature.alg`, not `signature_alg`. `signature.alg` IS inside `signature` but `signature` itself excluded from `Body`. Alg not signed. `VerifySignature` dispatches on `alg`. S2-04 says verify `signature_alg`.
- Receipt `SignatureAlg="ES256"`. `signature` `Alg`,`Kid`,`Value`. `Kid` lookup keys. `DualSign` `Signatures`.

## system + nonce
- `Envelope` has `System`,`Nonce`. `BuildEnvelope` requires `system`. `nonce` reserved (removed from attributes; in envelope `ToMap.nonce`). Receipt has NO `system`/`nonce`. `mcp.go` generates action `nonce`. `nonce` not in signed `Body`. S2-02 separate replay; S2-04 include `system`,`nonce` in receipt or reference.

## envelope_digest recomputable
- `EnvelopeDigest(action)` = `DigestSHA256(CanonicalJSON(Envelope.ToMap()))`. `Act` stores `decision.envelope_digest`. `VerifyReceiptExternal` only checks `len(envelope_digest)==64`, not recompute. `httpapi` `envelope_digest` length.
- Cannot recompute from receipt today: `system`+`nonce` not stored; original request not retained; `resource.attributes` mutated with `personal_data_refs`; receipt.Resource adds `stage`,`amount`,`currency`; envelope `resource` only `{type,id}` + non-reserved `attributes`. Need `system`,`nonce` + exact original envelope attributes retained. `approval.envelope_digest` recompute exists in `validator.go` (`cannot recompute envelope_digest`) but that's approval→action, not receipt→envelope.

## can't break tests
- `httpapi` checks `id==rcp_+bodyHash[:16]`; `httpapi.go` checks `envelope_digest` len; `testdata/vectors.json` `TestPythonSignatureVerifiesInGo`, `TestEnvelopeVectors`, `TestDecisionVectors`; `VerifyChain` tests sign `Body()`. Adding Body fields/changing `id`/sign-order breaks tests/data unless updated. 
- "can't break tests" strictly (no test edits) ⇒ additive verification; can't add to signed `Body()` without breaking signature vectors. 

## What's already protected
`prev_hash`, `outcome`,`decision`,`resource`,`actor`,`action`,`action_type`,`delegation_id`,`fleet` are signed + chained. `decision.envelope_digest` + `profile_digest` are inside signed `decision`. `signature` excluded by design. S2-03 `allowed_pending` + result receipt `appendDownstreamResult`.
