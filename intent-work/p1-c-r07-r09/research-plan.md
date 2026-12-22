# Research plan - P1-c: R07 gate re-check + R09 deployed lineage

Intent: make the deployed gate refuse a widening bundle that lacks two distinct
signatures, and refuse to serve a projection whose mandate lineage is missing,
stale, or below the floor - without re-deriving the widening delta at the gate.

| ID | Question | Derived keywords | Status |
|---|---|---|---|
| L1 | Where does the widening verdict live today and who can read it at load? | `widening`, `bundle.json`, `BundlePolicy`, `LoadMCPWrapper` | done |
| L2 | How can a widening bundle carry two bundle signatures if compile only has public mandate keys? | `DualSign`, `Signer`, `devSignerForDir`, `bundle_trusted_keys` | done |
| L3 | What exactly must the gate verify for R07 without a predecessor mandate? | signed verdict, pairwise distinct kid, matched trusted key, MD-E006/E007 | done |
| L4 | Where is the per-harness lineage recorded and which deployed artifact does the gate read? | `harness.json`, `PackProjection`, `mcp.json`, `mandate_digest`, `provenance_index` | done |
| L5 | What does "stale" mean for the deployed lineage and how does the floor interact with the signed digest? | `mandateAtOrAboveFloor`, `MD-E010`, `MD-E005`, signed policy | done |
| L6 | Which existing tests assert the old shapes and must be rewritten (never deleted)? | `mandate_dual_sign_test.go`, `p1r05_determinism_test.go`, `pack_test.go` | done |

## Limiting factors
- L2 is the bottleneck: without a second bundle signing key the gate rule would
  make every widening compile uninstallable. Researched fix: operator-supplied
  `--bundle-signer` keys, so the same two parties that sign the widening mandate
  sign the bundle policy that records the verdict.
- L4: `harness.json` exists but no deployed config names it; adding the lineage
  to `mcp.json` is the smallest path that the gate can actually show a file for.
