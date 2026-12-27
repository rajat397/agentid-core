# Second-language receipt verifier (R8)

Stdlib-only Python verifier: canonical JSON mirrors
`internal/agentid/canon.go`, content addressing mirrors
`Receipt.Body`/`Hash`, ES256 verification is pure-Python P-256.
No Go code is imported or executed.

## Modes

- `verify.py [vectors.json]` — replay the published P20 vectors and
  compare against each entry's expected verdict.
- `verify.py --receipt FILE [--keys vectors.json]` — verify one live
  receipt object (keys/kid map comes from the vectors file by
  default).
- `verify.py --bundle DIR [--keys vectors.json]` — verify every line
  of `DIR/receipts.jsonl` plus prev_hash chain linkage.

Exit codes: `0` all valid, `1` any invalid/mismatch,
`3` no mismatches but at least one `valid_primary_pq_pending`
(ML-DSA-65 leg unverifiable in stdlib Python — reported pending,
never silently valid).

## Parity (P20 vectors, Go vs Python)

| entry | Go verdict | Python verdict |
|---|---|---|
| allow-valid | valid | valid |
| deny-valid | valid | valid |
| pending-pq | valid_primary_pq_pending | valid_primary_pq_pending |
| tampered-reason-code | invalid | invalid |

Falsifiers: `TestSecondVerifierPythonVectors` (vectors + tampered
copy) and `TestSecondVerifierLiveModes` (receipt/bundle modes,
broken linkage) in `internal/agentid/r8_second_verifier_test.go`;
CI job `second-verifier` in `.github/workflows/ci.yml`.

Known divergences from `canon.go` on inputs a conforming Go signer
cannot produce: combining-mark/astral handling beyond the vectors,
non-integer numbers (Go rejects; Python rejects fractional too),
lone surrogates (unrepresentable in Go strings from JSON decode).
