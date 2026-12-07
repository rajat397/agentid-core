# Findings — S2-04 remaining

## Current signed schema (verified in code)
`Receipt.Body()` (types.go) signs exactly: `action`,`action_type`,`actor`,`decision`,`delegation_id`,`fleet`,`outcome`,`prev_hash`,`resource`,`issued_at`,`signature_alg`,`system`,`nonce`. `signature`/`signatures` excluded. `id` NOT in Body. `id=rcp_`+full sha256(CanonicalJSON(Body-without-id)); `Ledger.Append` assigns + rejects wrong id; `VerifyReceiptExternal` checks `id==rcp_+Hash`. `system`=`ActionSystem()` (`resource.system`|`attributes.system`); `nonce`=`EnvelopeNonce()` (`resource.nonce`|`resource.attributes.nonce`; plus resource.nonce in this tree). `signature_alg` signed; dispatch `VerifySignature` uses unsigned `signature.alg`.

## Remaining NOTs (LIMITATIONS S2-04) vs code
- `VerifyChain` did NOT verify `id`; `VerifyHashes` did NOT verify `id`. -> CLOSED (TDD).
- `VerifyChain` did NOT verify `signature_alg`; signed `signature_alg` can disagree with unsigned `signature.alg` while signature still verifies (proven by test). -> CLOSED (TDD).
- `VerifyChain` does NOT separately verify `system`/`nonce` (they ARE inside signed Body; nothing re-checks vs resource). NOT closed.
- `MaxClockSkew` (`Profile.MaxClockSkew=30`) NOT applied to `issued_at`; `issued_at` signed but no time parse / not-too-far check in `VerifyChain`. NOT closed. `timeLayout="2006-01-02T15:04:05Z"` no fractional. `TotalFor` string-compares `issued_at < periodStart`; invalid `issued_at` silently counted (S2-18 dep; S2-04 lists it but risky). NOT closed.
- `envelope_digest`: `EnvelopeDigest(action)` exists; recorded in `decision.envelope_digest`; required + recomputed for APPROVALS (`validator.go`); checked `len==64` in `VerifyReceiptExternal`; NOT in signed `Body`; NOT recomputed from receipt; receipt lacks original full action/envelope attributes to recompute. NOT closed. (needs schema-v2 + retained envelope; `resource` partial only)
- `approval*` (`approver`,`approval_id`,`approval_digest`,...): `approval_id` appears in `decision`; `approval` object NOT in `Receipt`; not separately verified; approval durable evidence = S2-05. NOT closed.
- `downstream_status`: inside signed `outcome`; separate second receipt `appendDownstreamResult`; `TotalFor` skips `downstream_status`; NOT separately verified; NOT exactly-once; S2-03. NOT closed.
- `CMS` external TSA: `anchor.go` `ParseTimestampResp` STRUCTURAL only; `BuildMockTimestampResponse` own-mock; comment: "CMS chain-of-trust verification against the TSA certificate is still an external openssl operation"; `DefaultTSA=https://freetsa.org/tsr`; `demo-anchor` own-mock NOT real external TSA; NOT external CMS. NOT closable offline/no network. NOT S2-04 core.

## Cryptographic note
Literal `id` inside `Body` + `id==Hash(Body)` is circular. Correct form `id==Hash(Body-without-id)` full digest — already the implementation; my check verifies it.

## CMS / TSA honesty
External CMS TimeStampToken trust cannot be established without (a) real external TSA, (b) network or pre-fetched response + cert chain, (c) trust root, (d) CMS `SignedData` signature verification (currently external openssl, not in-Go). Offline + no network => NOT close. Not counted as S2-04 core; separate anchoring concern.

## Honest conclusion
CANNOT close all `NOT`. Closed offline non-schema `id` + `signature_alg`. Remaining need schema-v2 + fixture re-sign + S2-18/S2-03/S2-05 + key ownership; CMS external TSA needs network + trust root; NOT full S2-04; NOT exactly-once.
