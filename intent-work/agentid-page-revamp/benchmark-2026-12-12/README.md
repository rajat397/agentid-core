# Gate latency measurement — 2026-12-12

Reproducible artifact for the latency line published in `#proof`
(playground/index.html). Harness: `tools/benchgate` (committed).
Raw result: `result.json` in this directory.

## Method

- Server: `agentid hook-serve --config <mint-dev output>/mcp.json`
  (local dev ES256 signer + in-process default PQ signer; not a
  production ExternalSigner/KMS configuration).
- Client: Go `benchgate`, sequential loopback POSTs to
  `POST /v1/pre-tool` with the documented `purchase_ads` payload
  (side_effect, no approval supplied) — deny path only, receipt
  dual-signing included, downstream call excluded by construction.
- Warm-up: 10 unrecorded requests. Measured: n=200. Percentiles:
  nearest-rank ceil(p*N). The harness asserts every measured
  response was deny-with-receipt and exits nonzero otherwise.
- Machine: AMD Ryzen 3 3250U (x86_64 laptop), Linux, loopback only.

## Rerun

```bash
go run ./cmd/agentid mint-dev --out /tmp/agentid-gate
go build -o /tmp/agentid-gate/agentid ./cmd/agentid
/tmp/agentid-gate/agentid hook-serve --config /tmp/agentid-gate/mcp.json \
  --addr 127.0.0.1:18099 &
go run ./tools/benchgate --base http://127.0.0.1:18099 --n 200 --warmup 10 \
  --out result.json
```

Published page numbers are rounded from this file's raw values.
