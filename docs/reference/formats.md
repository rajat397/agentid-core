# agentid formats (published registry)

Versioned wire formats. A format change MUST bump its version; artifacts
of older versions keep verifying under their own version forever
(P20-R06). Verifiers dispatch explicitly on version (P13-R08/P14-R08).

| Format (spec name) | Wire identifier | Version location | Verifier |
|---|---|---|---|
| Receipt (`agentid-receipt/v1`) | `schema_version` integer in receipt body (1 current; included in body digest for ≥2) | `types.go` Receipt.SchemaVersion | `VerifyReceiptExternal`, `VerifyChain`, `VerifyHashes` (0/1/2 supported, unknown rejected) |
| Mandate (`agentid-mandate/v1`) | `schema_version: "agentid-mandate/v1"` string | compile.go validation | strict v1 parser; v2 rejected as unknown version |
| Pack (`agentid-pack/v1`) | `schema_version` integer 1 in pack manifest | `pack.go` | pack verify (signed manifests) |
| Evidence bundle (`evidence-bundle/v1` in spec §P20.3) | `agentid-evidence/v1` (wire truth; alias documented here) | `evidence.go` evidenceVersion | `VerifyEvidenceBundle` (+ trusted-keys variant) |

Receipt body: canonical JSON (sorted keys, exact numbers via
`json.Number`, duplicate-key rejection) signed ES256 primary +
ML-DSA-65 additional leg; `id == "rcp_" + SHA256(Body without id)`;
`issued_at` is inside the body digest (evidentiary time, P13-R03).

Published vectors: `testdata/p20-receipt-vectors.json`
(`agentid-receipt/v1`, verify-only entries + expected verdicts; pure
JSON data, consumed by `TestP20ReceiptVectors`). The file is immutable
once published — corrections are a new version, never an in-place edit
paired with silent expectation changes. Regeneration uses a
deterministic seeded signer (`UPDATE_P20_VECTORS=1 go test -run
TestP20ReceiptVectors` in `internal/agentid`): re-runs rewrite only
ECDSA signature values and derived receipt ids (keys fixed); update
the pinned digest in `conformance-p20.md` in the same change. Other vector sets
(`testdata/vectors.json` canon/envelope/decision/predicate/status
sections, `internal/agentid/testdata/p1r05|p11` goldens) are internal
determinism fixtures with env-gated regeneration; they are not the
published conformance vectors.
