# Incident playbook — agentid on-call without vendor

**Status:** runbook. Read without vendor. All commands are against your own
host, bundle, and metrics — no `agentid` cloud call.

## Deny storm

**Signal:** `agentid_decisions_total{outcome="deny"}` spikes; alert
`AgentIDHighDenyRate` firing; `agentid_verification_failures_total` flat.

**Triage (2 min):**
```bash
curl -s http://127.0.0.1:8080/metrics | grep agentid_decisions_total
./bin/agentid evidence verify --file ./quickstart/quickstart-bundle.json
```

- If bundle verifies and denies carry `reason` with `max`/`budget`/`cosign_above`: policy is doing its job — check recent delegation/profile change.
- If no recent change and denies are `policy unavailable`: check `GET /v1/keys` and status token age (`agentid_status_age_seconds`).

**Mitigate:**
- Re-publish correct delegation/profile via your config manager, then
  `curl -s http://127.0.0.1:8080/healthz` must be 200 `{"status":"ok"}`.
- Do not bypass the gate.

**Verify:** `agentid_decisions_total{outcome="allow"}` resumes; alert clears.

## Key compromise

**Signal:** Suspected private key exfiltration (current.pem or retired).

**Immediate (5 min):**
```bash
agentid rotate --dir ./keys --overlap 3600
curl -s http://127.0.0.1:8080/v1/keys | grep kid
```

- New `current.pem` active, old `retired/<kid>.pem` retained with
  `retired/<kid>.expires_at` (now+overlap). Both kids appear at
  `GET /v1/keys` and `VerifyReceiptExternal` accepts old and new during
  overlap.

**After overlap:** `rm ./keys/retired/<kid>.pem ./keys/retired/<kid>.expires_at` and reload. Old kid disappears from `/v1/keys`; old receipts now fail `primary_signature: kid not published` — expected stale denial.

**Verify:** `./bin/agentid evidence verify --file <new-bundle>` with new delegation; old bundle still verifies only during overlap.

## Anchor gap

**Signal:** `agentid_anchor_gaps > 0` or ledger head without anchor stamp; alert `AgentIDAnchorGap`.

**Triage:**
```bash
curl -s http://127.0.0.1:8080/metrics | grep agentid_anchor_gaps
./bin/agentid verify-anchor --file anchors.jsonl --ledger anchors.jsonl.ledger.jsonl  # per docs/reference/long-horizon-evidence.md
```

- If TSA unavailable: gap is time-bound, not data loss — ledger remains tamper-evident, only third-party timestamp missing.
- Re-anchor from head hash when TSA returns; gap counter clears on next successful anchor.

**Mitigate:** no gate bypass; do not purge ledger to hide gap.

## Failed upgrade

**Signal:** New binary fails `healthz` or `evidence verify` after deploy; alert on version mismatch or verification failures.

**Rollback (verified digest, not tag):**
```bash
# The digest you verified at release time, not the mutable tag.
DIGEST="sha256:393d7c38a00d066d750c9dd2aeb137c7338560684b781338689171f77cf192e6"
docker pull ghcr.io/rajat397/agentid-core@sha256:393d7c38a00d066d750c9dd2aeb137c7338560684b781338689171f77cf192e6
# or binary:
AGENTID_VERSION=v0.2.0 INSTALL_DIR=/tmp/rollback bash scripts/install.sh
/tmp/rollback/agentid version
curl -s http://127.0.0.1:8080/healthz
./bin/agentid evidence verify --file ./quickstart/quickstart-bundle.json
```

- If `healthz` is 200 and bundle verifies, traffic is safe on rolled-back digest.
- Record `git log --oneline -1` of rolled-back binary and retained `SHA256SUMS` in incident log.

## General

- All metrics at `GET /metrics`; health at `GET /healthz`; keys at `GET /v1/keys`.
- No PII in metrics labels (outcome, adapter only).
- If `LoadRotatingSigner` fails with `retired key <kid>.pem: ...`, restore `current.pem` from `retired/<kid>.pem` and retry `agentid rotate`.
