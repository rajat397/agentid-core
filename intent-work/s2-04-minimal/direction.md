# Direction — S2-04 highest-value minimal

Question: given can't break tests, which minimal slice has highest value for F11?

## Two readings of "can't break tests"
- **A strict:** don't edit tests/testdata; `go test ./...` stays green. 
- **B signed:** must sign fields, not just verify. F11 wants signed. B conflicts with A for current vectors.

## Recommendation (concise)
**If A strict (additive, no signed-payload change):** highest-value minimal =
1. verify `id == rcp_ + Hash(Body)` in `VerifyChain` (not just `VerifyReceiptExternal`); full digest not `[:16]`; 
2. verify `issued_at` parses + `issued_at <= now + MaxClockSkew`; use `timeLayout` fractional; 
3. `TotalFor` robust `time.Parse` on `issued_at` vs `periodStart`; 
4. verify `signature_alg`. 
No `Body()` change; can't break tests. But fields aren't newly *signed*.

**If F11 signed is required (B):** smallest signed slice = add `issued_at` + `signature_alg` (+ `system` + `nonce` + `envelope_digest`) to `Body`. `issued_at`+`signature_alg` highest value, smallest. `system`,`nonce`,`envelope_digest` = separate next bundle for replay + recompute. **`id` should NOT be in `Body`** if `id==Hash(Body-without-id)` + body signed. Breaks `httpapi` + `testdata/vectors.json` + sign-order; update source + testdata, keep tests passing. Can't avoid testdata change. 

## On user's proposal: `issued_at` check + `system`+`nonce` + `envelope_digest` recomputable
- `issued_at` check on unsigned `issued_at` insufficient. Signed `issued_at` + check + `MaxClockSkew` + fractional + `TotalFor` parse is highest-value minimal for `issued_at`.
- `system`,`nonce` not on Receipt; add + include in `Body`. `system`+`nonce` also needed for `envelope_digest` recompute. S2-02 replay separate but same fields.
- `envelope_digest` recomputable needs `system`,`nonce`,`action`,`resource`,`attributes`,`stage` exactly as `BuildEnvelope`; currently `system`+`nonce` not retained + `resource.attributes` mutated + extra keys. Can't recompute today. `decision.envelope_digest` already present + signed inside `decision`.
- Proposal omits `signature_alg` and `id`. `signature_alg` check cheap; `id` recomputation cheap; not required by proposal. 

## Single highest-value minimal answer
**Sign `issued_at` + check it (`MaxClockSkew`, `issued_at<=now`, fractional `timeLayout`, `TotalFor` robust parse).** Closes most tamper + correctness for least change. `system`+`nonce`+`envelope_digest` recomputable = second bundle; `id` full-digest verify + `signature_alg` = cheap additive hardening. NOT literal F11 `id` in `Body` (self-referential). Under strict can't-break-tests, only additive verification is safe; signed additions require updating `httpapi`+vectors.

## Not recommended now
Full F11 one shot; `id` in `Body`; changing `id` to full digest without updating `httpapi`; `envelope_digest` recompute without retaining exact envelope. No claim tests break-free if signed payload changes. No implementation performed; ask confirmation.

## Acceptance criteria (if implemented, TDD RED first; can't break existing tests)
1. `go test ./... -count=1` green; no test edits for additive slice; signed slice updates source+testdata not test assertions. 
2. `issued_at` signed (if B); tamper `issued_at` → `VerifyChain`/`VerifyReceiptExternal` fail. 
3. `issued_at` invalid/not-parse → fail; `issued_at > now+MaxClockSkew` → fail; `MaxClockSkew` applied; `timeLayout` fractional; `TotalFor` robust time parse not string compare. 
4. `id` recomputed `id==Hash(Body-without-id)`; full digest (not `[:16]`); `httpapi` matches. (`id` not in `Body`.) 
5. `signature_alg` verified; `system`,`nonce` stored + (if B) in `Body`; `envelope_digest` recomputed == `decision.envelope_digest`. 

## Files (if implemented)
`types.go`,`ledger.go`,`flow.go`,`envelope.go`,`httpapi.go`,`profile.go`,`pq.go`,`sqlite_ledger.go`,`testdata/vectors.json`. (roadmap lists `evidence.go`; envelope recompute lives `envelope.go`.)
