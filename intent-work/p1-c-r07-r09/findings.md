# Findings - P1-c

- L1: `compile.go` computed the widening delta with `ClassifyMandateWidening` and wrote it only to `bundle.json`'s outer `widening`/`widening_reasons`; `BundlePolicy` (the signed body) did not carry it. `LoadMCPWrapper` never read it. Confidence: high (read the code).
- L2: `compile` has only the mandate envelope's public keys; it cannot mint a second bundle signature for the mandate signers. The existing `DualSign(payload, signers)` helper and the `Signer` interface make an operator-supplied signer list the smallest honest mechanism: `--bundle-signer KEY.pem`. Confidence: high.
- L3: the gate can only verify bundle signatures (the mandate envelope is not deployed). `verifyBundleSignature` already matches each signature to a trusted key, so distinctness by `kid` and matched key index mirrors the compile-side `checkWideningSignatures`. Confidence: high.
- L4: `pack.ApplyMandatePack` writes `harness.json` with `mandate_version`/`mandate_digest`/`provenance_index`, but no deployed config names `harness.json`, and `LoadMCPWrapper` reads `mcp.json`. `mcp.json` already carried the mandate version/digest; only the provenance index was missing. Confidence: high.
- L5: `mandateAtOrAboveFloor` compares a `(version, digest)` pair with equality at the same version. The existing load check used the unsigned config copy; applying it to the verified signed policy is the honest R09 check. A lineage mismatch is `MD-E010`, a floor miss `MD-E005`. Confidence: high.
- L6: only `mandate_dual_sign_test.go` asserted the outer `widening` bool; `p1r05PolicyBody` rebuilds the policy by hand and must learn any new signed member. Confidence: high.

## Unverified / caveats
- The second bundle key is not cryptographically tied to the mandate approver: the gate cannot re-verify the mandate signatures. This is recorded in LIMITATIONS, not hidden.
- No production custody path exists for bundle signers; the dev-file signer is the only implementation today.
