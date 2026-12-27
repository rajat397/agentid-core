# P20 conformance claim

Claim: `agentid-conformance/P20/v1-core` for the scope listed below.
Spec: `docs/ideal-state/specs/P20-interoperability.md` (revision
2026-12-26 P20-A).
Vectors: `testdata/p20-receipt-vectors.json`
vectors_sha256: 13ebab76c1a7c131edf41e9eaef45b6e1c6ef34251970c960866faeb827dc62e
Results: `TestP20ReceiptVectors` (allow/deny valid, pending-PQ
verdict, tampered invalid) via `go test ./internal/agentid -run TestP20ReceiptVectors`;
full suite via `bash scripts/commit-check.sh`.

| Req | Status | Evidence |
|---|---|---|
| R01 formats versioned/open, Apache-2.0 verifier | partial | LICENSE (Apache-2.0) + `docs/reference/formats.md` registry; receipt/mandate/pack/bundle versions above. A stdlib-only Python second verifier ships at tools/second-verifier/verify.py and reproduces all P20 verdicts (pending-PQ reported, exit 3); ML-DSA-65 leg unverifiable there by design. |
| R02 language-neutral vectors | partial | `testdata/p20-receipt-vectors.json` is pure data (receipts + keys + expected verdicts) verified as data; the stdlib Python second verifier (R01 row) now consumes them. Internal goldens remain Go-consumed. |
| R03 standards mapping honesty | partial | `docs/reference/standards-matrix.md` §7 "Where we are behind" + `standards-conformance.md` gaps; P20 rows added there. |
| R04 verification without hosted service | shipped | Zero-network falsifier `TestP14ZeroNetworkVerification` + offline CLI/HTTP verifiers. |
| R05 claim names version/vectors/results | partial | This artifact (spec version + vector digest + named tests). No badge/certification implied. |
| R06 old artifacts verify under own version | partial | Receipt schema dispatch 0/1/2 (v99 refused) + mandate v1 strict + bundle v1 gate; no format migration path (chosen-only). |
| R07 offline-first features | partial | CLI-first surfaces (quickstart/doctor/verify/explain); no console-only capability known; not mechanically gated. |
| R08 no status overclaim | partial | Statuses above capped at evidence; claims-check script gates forbidden claim wording in CI. |

This claim is only as strong as the pinned vector digest: any change
to the vector file invalidates the digest line and
`TestP20ReceiptVectors` fails until this document is updated in the
same change.
