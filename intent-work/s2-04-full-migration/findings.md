# Findings — can full signed-schema migration + fixtures complete?

## Short answer
**Not as currently scoped.** Current `agentid-core` explicitly reverted signed-schema additions because pre-signed fixtures break, and the repository still says full S2-04/F11 is not done. A full migration can complete **only as a versioned schema-v2 migration with fixture regeneration, explicit historical v1 handling, corrected sign order, complete verification, and retained envelope data**. It cannot complete under a literal reading of “add `id` inside `Body`, verify `id==Hash(Body)`,” because that is cryptographically circular. It also cannot complete under a strict reading of “can't break tests / don't change fixtures” while changing signed bytes.

## Observed current state
### Current v1 signed schema
- `Receipt.Body()` in `internal/agentid/types.go:100-113` signs exactly `action`, `action_type`, `actor`, `decision`, `delegation_id`, `fleet`, `outcome`, `prev_hash`, `resource`.
- `Receipt.Hash()` hashes canonical JSON of `Body()` (`types.go:115-122`).
- `ToMap()` emits `id`, `issued_at`, `signature_alg`, optional `signature`, optional `signatures`, plus body fields (`types.go:167-191`), but those extra fields are not in `Body()`.
- `ReceiptFromMap` returns `Receipt`, not `(Receipt, error)`, and silently ignores unknown fields (`types.go:143-165`).
- No `schema_version` field on `Receipt` or `ToMap`.
- Current `SignatureAlg` is `ES256` in `Act` (`internal/agentid/flow.go:152,158`) but is not signed and not verified. There is pre-existing uncommitted duplicate `if receipt.SignatureAlg == ""...` in `flow.go`; not touched.
- `Signature` fields `alg`, `kid`, `value`; `Signatures []Signature` for additional signatures; `DualSign` signs the same payload (`internal/agentid/signing.go:167-178`).

### Current ID and chain
- `Ledger.Append` assigns `id="rcp_"+DigestSHA256(CanonicalJSON(Body()))[:16]` if ID empty (`internal/agentid/ledger.go:31-53`). Truncated 16 hex chars, not full digest.
- `VerifyHashes` checks `prev_hash` and `Hash()` chain links only; does not verify `id` (`ledger.go:59-81`).
- `VerifyChain` checks `prev_hash`, signature(s), and chain hash; does not verify `id`, `signature_alg`, `schema_version`, `issued_at`, `system`, `nonce`, envelope digest, or schema completeness (`ledger.go:83-131`).
- `VerifyReceiptExternal` checks `id=="rcp_"+bodyHash[:16]`, signature, `issued_at` length, `envelope_digest` length; no schema-version check. `id` prefix truncation remains. It adds body-hash failure but then slices `bodyHash[:16]`, which can panic if `Hash()` returns an error and an empty string (`internal/agentid/httpapi.go:113-153`).
- `prev_hash` is current chain-head hash of previous body; previous `id` is not itself chain input except through previous body/signature exclusion.

### Current sign order / mutation
- `Act` constructs receipt, signs `receipt.Body()`, then `ledger.Append` assigns `id`, then `mcp` can append S2-03 downstream result and append result receipts (`internal/agentid/flow.go`; `internal/agentid/mcp.go`; `ledger.go`).
- Current v1 signs body before `id` assignment. `id` is unsigned but derived from final body; signature doesn't protect ID. `issued_at` set before signing in `Act` but unsigned.
- S2-03 second receipts `appendDownstreamResult` append a separate signed result receipt with `downstream_status`, `executed`, `downstream_ref`, `completed_at`, etc. `TotalFor` skips receipts containing `outcome.downstream_status` to avoid double counting (`ledger.go:145-148`). This behavior must remain.
- `allowed_pending != succeeded`; no atomic cross-system proof; not exactly-once.

### Current time
- `timeLayout="2006-01-02T15:04:05Z"` no fractional seconds in receipts (`internal/agentid/types.go` / `flow.go` historical finding; `ledger.go` current `TotalFor` string compare).
- `issued_at` unsigned; no `issued_at<=now+MaxClockSkew` check for receipts; profile `MaxClockSkew` default 30 but unused for receipt verification (`profile.go`).
- `TotalFor` does `receipt.IssuedAt < periodStart` string comparison; invalid timestamps are not rejected (`ledger.go:133-172`).
- S2-18 is a separate dependency in roadmap for full time discipline.

### Current envelope
- `BuildEnvelope` canonicalizes action/system/resource/attributes/nonce/stage; reserved keys are removed from attributes (`internal/agentid/envelope.go:7-67`).
- `EnvelopeDigest` hashes `Envelope.ToMap()` canonical JSON (`envelope.go:69-80`).
- `Act` stores `decision.envelope_digest=EnvelopeDigest(action)` inside signed `decision`, but original request is not retained; `Resource` can be mutated with `personal_data_refs`, `amount`, `currency`, `stage`, etc.; `system`/`nonce` not reliably retained on Receipt; cannot recompute from Receipt today.
- `Receipt.ActionSystem()` and `Receipt.EnvelopeNonce()` read resource system/nonce if present; they do not prove signed retention or recompute envelope digest. Existing `Approval` recompute checks approval→action, not receipt→envelope.

### Current approval/downstream fields
- Receipt has no `approver`, `approval_id`, `approval_digest`, `approval`, `approval_request_id`, `approver_key` fields. Full F11 roadmap asks for `approver`, `approval_id`, `approval_digest`, `approval*`, `downstream_status` in signed body, but current Receipt cannot supply them.
- `downstream_status` exists inside `outcome` for S2-03 second receipts; `outcome` itself is signed. But top-level signed `downstream_status` field is not present.
- `approval.envelope_digest` may exist inside signed `decision`, but not separately signed top-level `approval_digest`.
- S2-05 approval durable evidence is separate later work; full S2-04 + S2-05 dependency should not be silently claimed.

### Current persistence
- `SQLiteLedger` table `receipts(seq,id,json,prev_hash)`, no `schema_version`; append-only triggers prevent update/delete; `id UNIQUE`; canonical `ToMap()` JSON stored; `Load ORDER BY seq`; `Rebuild` runs `VerifyChain`; no schema migration or unknown-version check (`internal/agentid/sqlite_ledger.go`).
- SQLite `AppendReceipt` does not itself verify chain head or recompute ID under transaction; relies on caller. S2-11 full durable concurrency is separate; full signed schema migration does not automatically complete S2-11.
- Historical signed rows cannot be updated in place under append-only triggers; re-signing historical receipts would change evidence. Need explicit v1/v2 handling.

### Current fixtures
- `testdata/vectors.json` has signed `decisions`, `crypto`, `canon`, `envelope` vectors; `TestPythonSignatureVerifiesInGo`, `TestDecisionVectors`, `TestEnvelopeVectors`, Go/Python cross-tests depend on exact bytes, signatures, IDs, `prev_hash`, `envelope_digest`.
- `tests/fixtures/` has anchor/bucket signed fixtures; `testdata` has `vectors.json`.
- `docs/LIMITATIONS.md` S2-04 currently says attempted `issued_at`,`signature_alg`,`system`,`nonce`; **NOT added; `Body` unchanged; pre-signed fixtures break; reverted; NOT full S2-04**; `id` not verified; `id` truncated; `MaxClockSkew` not checked; not exactly-once.
- Git history has `31cd99b` titled `S2-04 sign issued_at + signature_alg + system + nonce`, but diff did not change `Body`; `b02b822` honestly reverts docs. Only `SignatureAlg` default and `ActionSystem`/`EnvelopeNonce` helpers remain; `Body` unchanged.
- Strict “can't break tests” conflicts with full signed schema migration. Current honest state is baseline green because migration was reverted.

## Primary sources inspected
- Local `internal/agentid/types.go`, `ledger.go`, `flow.go`, `envelope.go`, `httpapi.go`, `signing.go`, `profile.go`, `sqlite_ledger.go`, `mcp.go`.
- `docs/LIMITATIONS.md` S2-04.
- `/home/rajat/agent-identity/intent-work/brutal-review/stage-2-roadmap.md` S2-04/F11, S2-18, S2-03, S2-05, S2-11 ordering.
- `intent-work/s2-04-minimal/{research-plan,findings,direction}.md`.
- `testdata/vectors.json`, `tests/fixtures`, `tools/py-reference`.
- Git status/log/diff in `agentid-core`.

## Baseline verification
Command run (no production changes):
```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath /home/rajat/sdk/go1.27.0/bin/go test ./... -count=1
```
Result: **GREEN**. Packages `api`, `integration`, `internal/agentid` passed; no-test packages listed. Existing uncommitted `internal/agentid/flow.go` duplicate line did not fail tests. This proves current v1 baseline, not full migration.
