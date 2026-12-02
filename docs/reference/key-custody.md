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

## PQ stability

`DefaultPQSigner` (`dev_pq_key`, ML-DSA-65) is a development PQ signer.
Its public material is `raw-b64url`, not PEM, and its stability across
restarts cannot be assumed (see `docs/reference/key-rotation.md` and
`docs/reference/long-horizon-evidence.md`). Production PQ requires the
enterprise PQ path or an explicit external `kid` with stable public
material. Until that path is productized, PQ in production is documented
as **deferred** — not silently dev.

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
