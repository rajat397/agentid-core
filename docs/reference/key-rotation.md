# Key rotation — hardened local keys

Tier 2 allows local keys only with rotation. This is the local
mechanism. Automation lives in `agentid-enterprise`.

## Model

`./keys/current.pem` is the signing key. Retired keys live in
`./keys/retired/<kid>.pem`. `LoadRotatingSigner` loads current plus all
retired as a `RotatingSigner` whose `PublicKeys()` publishes the overlap.
`/v1/keys` serves that set.

## Rotate

```bash
agentid rotate --dir ./keys              # overlap 3600s by default
agentid rotate --dir ./keys --overlap 720h
# or
bash scripts/rotate-keys.sh ./keys
```

First run creates `current.pem` (0o600) and `current.pub` (0o644).
Subsequent runs archive `current.pem` to `retired/<oldKid>.pem` (0o600)
and write `retired/<oldKid>.expires_at` (RFC3339, now+overlap); then
generate a fresh `current.pem`. Until expiry or manual deletion, both
keys are published and old receipts still verify. Writes are atomic
(temp + rename) so a crash cannot leave truncated files.

## End overlap / stale-key denial

After the overlap window, retired keys expire automatically via
`retired/<kid>.expires_at`; `LoadRotatingSigner` stops publishing them.
Operators may also delete retired files early:

```bash
rm ./keys/retired/<kid>.pem ./keys/retired/<kid>.expires_at
```

The next `LoadRotatingSigner` publishes only the new key. Receipts or
delegations signed by the retired key now fail verification (kid not
published → `primary_signature: kid not published`). This is the
stale-key denial path proven in `key_rotation_test.go`. If a retired
file is corrupted, `LoadRotatingSigner` now fails closed (returns error)
rather than silently dropping the key.

## Recovery

Rotation writes are atomic (temp file + rename). If `LoadRotatingSigner`
fails with `retired key <kid>.pem: ...`, restore `current.pem` from
`retired/<kid>.pem` and retry `agentid rotate`. Concurrent `rotate`
invocations should be serialized (single operator); no file lock is held.

## No network

Rotation is file-only. Publishing is via the caller's own
`NewVerificationHandler(keys)`. No outbound fetch.

## Enterprise

Automated rotation, HSM/KMS custody and overlap issuance are commercial.
This local path is the Tier 2 honest fallback, not a substitute for
hardware custody at scale.
