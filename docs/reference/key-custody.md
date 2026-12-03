# Key custody — dev keys never become production trust anchors

**Status:** guardrail. Dev keys fail closed in production; hardened local
with rotation is the Tier-2 honest fallback.

## Rule

`NewMCPWrapper` with `Fleet == "production"` and a `*DevSigner` fails closed:

```
dev keys not allowed in production: use ExternalSigner or RotatingSigner via key rotation
```

- `Fleet == "production"` is the production gate. Any other fleet
  (`"dev"`, `"staging"`, `"quickstart"`, `""`) keeps `*DevSigner` allowed
  for local development, tests, and `quickstart` (which runs with dev
  keys by design).
- `RotatingSigner` that wraps `*DevSigner` keys via `RotateLocalKeys` +
  `LoadRotatingSigner` is **allowed** in production — it is the hardened
  local path (overlap via `retired/<kid>.expires_at`, atomic writes,
  fail-closed on corrupted retired). See `docs/reference/key-rotation.md`.
- `ExternalSigner` (KMS/HSM) is allowed in production and is the
  commercial path. No private key is held in-process.

## Why this default

Dev keys are single PEM files on disk with no HSM, no audit, no rotation
automation. Allowing them as the trust anchor in production would make the
production `root_key` and receipt `kid` repudiable. Fail-closed forces the
operator to choose: hardened local rotation or KMS.

## PQ trust anchor

Two PQ paths ship, no longer deferred:

- **Hardened local durable PQ trust anchor.** `PQSigner`
  (`internal/agentid/pq.go`, ML-DSA-65 FIPS 204) with a stable `kid` and
  stable public material (`raw-b64url`, not PEM). Durable reconstruction:
  `PQSignerSeed` + `PQSignerFromSeed`, or `LoadOrCreatePQSigner(path,
  kid)` which writes raw seed `0o600`. Signature verification of
  `ML-DSA-65` is shipped in both Go and the Python oracle. This is the
  Tier-2 honest fallback — `PQ verification no longer dev-only`.
- **KMS/HSM.** inject a stable external `PQSigner` or use
  `ExternalSigner`; no private key in-process.

`DefaultPQSigner` (`dev_pq_key`, ML-DSA-65) remains a **development**
PQ signer (process-wide, not durable; `cannot be assumed` across restarts)
and must not be used as a production trust anchor. Use durable
`LoadOrCreatePQSigner` or KMS in production.

## Falsifier

A `Fleet == "production"` wrapper created with `*DevSigner` succeeds, or a
`RotatingSigner`/`ExternalSigner` in production is rejected — either is a
failure of this guardrail. Tested in `internal/agentid/custody_test.go`.

## What to do

- Local dev: use `Fleet != "production"` or `quickstart`.
- Team self-hosted (Tier-2): run `agentid rotate --dir ./keys` and use
  `LoadRotatingSigner` (see key-rotation runbook).
- Production: use `ExternalSigner` with KMS/HSM.

No private key is ever published at `GET /v1/keys`; only public material
(`InferKeyInfo`) is exposed.
