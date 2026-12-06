# Direction — full signed-schema migration + fixtures

## Chosen answer
**Cannot complete today.** Current tree is honestly reverted v1; full migration requires explicit versioned v2 and fixture migration. It can be completed only after choosing scope and compatibility rules. No production files changed in this pass.

## Rejected literal reading
Do **not** add `id` inside `Body` and require `id==Hash(Body)`. Signed bytes would need to contain the digest of those same signed bytes; verification can never establish a fixed point. Correct formula:
```text
body' = canonical Body without id
id = "rcp_" + sha256(body') full hex
signature = Sign(body')  // or Sign(body' including all v2 fields except signature(s))
verify id == "rcp_" + sha256(body') && verify signature(s)
```
`id` remains excluded because derivable. `signature`/`signatures` cannot sign themselves. Any claim “sign all receipt fields” must mean **all semantic fields are inside `Body`**, with explicit exclusions `id`, `signature`, `signatures`, and no unknown unsigned semantic fields. If `schema_version` is stored, it must be inside `Body`. `id` outside body is derivable and not extra data.

## Minimal schema-v2 shape
If full F11 is truly required, additive v1 verification is not enough. Define `schema_version=2`, signed `Body` including at least:
- existing v1 fields;
- `issued_at`;
- `signature_alg`;
- `system`;
- `nonce`;
- `schema_version`;
- `approver` / `approval_id` / `approval_digest` / `approval_request_id` / `approval` as chosen;
- `downstream_status` / downstream fields as chosen;
- original envelope snapshot or exact `Envelope.ToMap()` + reserved-key policy for recomputing `decision.envelope_digest`.
Reject unknown unsigned semantic fields. Reject unknown `schema_version`. Keep `id`, `signature`, `signatures` explicitly excluded.

## Sign order
1. Build complete receipt body; no later mutation.
2. Validate boundary types, canonical JSON, `issued_at`, `schema_version`, system/nonce, envelope snapshot.
3. Read current chain head and set `prev_hash`.
4. Compute `id` from canonical body-without-id full SHA-256.
5. Verify `signature_alg` and sign exactly same canonical body; store signature(s) afterward.
6. Append only after signing; S2-03 result receipts use new chain head and sign after downstream facts are known.
7. SQLite append under same transaction as chain-head check/insert if durable mode used; commit before ack; never rewrite old signed rows.

## Compatibility
- **v1:** keep original signed bytes; verify with v1 rules; do not silently re-sign; `id==rcp_+hash[:16]` behavior may need legacy flag but full migration should not weaken v2.
- **v2:** explicit `schema_version=2`; regenerate IDs, `prev_hash`, signatures, `envelope_digest`; update `httpapi`; cross-language Go/Python fixtures.
- **History:** append-only. Preserve v1 rows; append explicit migration event if a v2 chain is created; no in-place `UPDATE`. Migration itself should be signed/auditable if it changes a chain.
- **Unknown:** reject unknown version and unknown fields; no silent drop.

## Fixture migration requirement
Keep existing v1 fixtures unchanged as legacy regression. Add separate v2 fixtures. Regenerate with a documented test-only key; update expected IDs, hashes, `prev_hash`, `signature.value`, `envelope_digest`, and timestamps; verify Go + Python + any other reference. Do not edit test assertions to hide breakage. Strict “can't break tests / don't edit fixtures” is incompatible with full signed migration; baseline green currently because v2 was reverted.

## What can be completed separately
A smaller **additive v1 hardening** can be completed without schema-v2 fixture regeneration:
- verify `id` full? no, v1 IDs are truncated; can only verify current `rcp_+hash[:16]` without changing schema;
- verify `signature_alg` matches `signature.alg`;
- parse `issued_at` and check `MaxClockSkew`;
- robust `TotalFor` time parsing.
But that is **not full signed schema migration**, not F11 completion, and not `envelope_digest` recompute.

## Acceptance criteria for hypothetical full completion
1. Explicit scope chooses full F11 vs smaller slice; no S2-18/S2-03/S2-05 silently assumed.
2. `schema_version=2`; unknown version/field rejected; `ReceiptFromMap`/decoder errors explicit; canonical JSON stable.
3. `id` full digest; `id==Hash(Body-without-id)`; verified in `VerifyChain`, `VerifyHashes`, `VerifyReceiptExternal`, replay; no truncated ID for v2.
4. `issued_at` signed; RFC3339Nano/fractional; invalid rejected; `MaxClockSkew` + `issued_at<=now+skew`; `TotalFor` parses and compares time not string; period semantics explicit.
5. `signature_alg` signed and verified; top-level vs per-signature alg defined; supported-alg policy; key `kid` trust; DualSign/PQ tested; unknown alg rejected.
6. `system`,`nonce`,`schema_version`, approval/downstream fields included per scope; no post-sign mutation.
7. `decision.envelope_digest` == recomputed `EnvelopeDigest` from retained exact envelope; reserved keys/attribute mutation handled; original request snapshot retained.
8. Chain `prev_hash`, S2-03 second receipts, `TotalFor` no double count, `allowed_pending != succeeded`, `DurableApprovalStore`, append-only SQLite preserved.
9. v1 legacy fixtures + v2 regenerated fixtures; Go/Python parity; tamper tests for every signed field; invalid schema/unknown field/unknown key tests.
10. TDD RED first; smallest implementation; GREEN; full repo checks; claims/limitations honest.
11. Full roadmap checks on final implementation: `go test ./... -count=1`, `go test -race ./... -count=1`, `go vet ./...`, `go build ./...`, `git diff --check`, `scripts/check-claims.sh`, `scripts/check-commercial-boundary.sh`, `scripts/check-ux-regressions.sh`, Python suites, `agentid config-check`, `go test -run 'Tamper|IssuedAt|RecomputeDigest'`.
12. Adversarial review no P0/P1; user confirms definitions and findings.

## Blockers / not done
- No user choice of exact schema scope/compatibility.
- No schema version in current receipt.
- No full v2 implementation.
- No regenerated v2 fixtures.
- `id` literal F11 wording self-referential.
- `envelope_digest` not recomputable.
- Missing full Receipt approval/downstream fields if full F11 is required.
- S2-18 time and S2-03/S2-05/S2-11 dependencies not complete.
- No production test RED/GREEN cycle run for migration; no claim tests/fixtures changed.
