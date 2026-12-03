# T16 durable PQ trust anchor

**Status:** shipped (hardened-local durable PQ; KMS PQ noted, not
shipped). Was explicitly deferred; now PQ verification is no longer
dev-only.

## What ships

- `PQSigner` ML-DSA-65 FIPS 204, stable `kid`, stable public
  (`raw-b64url`, not PEM). `internal/agentid/pq.go`.
- Durable reconstruction: `PQSignerSeed`, `PQSignerFromSeed`,
  `LoadOrCreatePQSigner(path, kid)` (raw seed `0o600`, create-or-load,
  atomic-ish write; hardened-local Tier-2 fallback). Caller-owned
  persistence; production may prefer KMS/HSM.
- `VerifySignature(AlgMLDSA65, ...)` already shipped Go + Python oracle
  (`py-reference`), no second-language deferral for this algorithm.

## DefaultPQSigner remains dev-only

`DefaultPQSigner("dev_pq_key")` process-wide, not durable, not
production anchor. `key-custody.md` says cannot be assumed.

## Falsifier

PQ public not stable across reconstruction, seed reconstruction fails
verification, durable key not surviving restart, `dev_pq_key` used in
production — `pq_persistence_test.go`, `pq_test.go`, `key-custody.md`.
