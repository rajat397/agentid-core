# T17 audit export + signer-key directory

**Status:** shipped. Customer-owned directory with portable evidence
bundle, public signer keys, and offline runbook. No signer service call.

## Use

```bash
agentid audit-export --out ./audit
agentid evidence verify --file ./audit/evidence-bundle.json
```

## Layout

- `evidence-bundle.json` — full `EvidenceBundle` (receipts, delegation,
  profile, signer keys, status tokens, manifest digest).
- `signer-keys/<kid>.pub` — public verification material only, mode 0644.
  No private key is ever written.
- `AUDIT.md` — offline verification steps (no network, no agentid service).

## Boundary

Export reuses `buildDemoLedger` for a self-contained, verifiable sample.
Production exports from customer ledger files use `evidence export
--ledger ... --delegations ... --profile ... --anchors ...`; the directory
API `ExportAuditBundle(dir)` is the productized shape for enterprise.

## Falsifier

Missing bundle, missing key directory, non-0644 public files, private key
in directory, or bundle not verifiable offline — `audit_export_test.go`.
