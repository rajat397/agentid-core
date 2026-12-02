# Observability pack

Renders against a real `agentid` run — no invented data. Metrics are
served at `GET /metrics` (Prometheus text) and `/v1/keys` publishes the
overlap for anchor checks.

## Metrics

- `agentid_decisions_total{outcome}` — allow/deny/shadow_* per `RecordDecision`
- `agentid_verification_failures_total` — signature/chain failures
- `agentid_status_age_seconds` — seconds since status token `iat`
- `agentid_anchor_gaps` — missing head anchors
- `agentid_adapter_healthy{adapter}` — 1 healthy, 0 unhealthy
- `agentid_pep_latency_seconds_sum/count` — decision latency

All are dependency-free, emitted via `internal/agentid/observability.go`
and rendered by `Metrics.Render()`.

## Dashboard

Import `grafana-dashboard.json` into Grafana. Each panel queries the
metric names above; no synthetic series.

## Alerts

`alerts.yaml` is a Prometheus rule group. Thresholds are defaults — tune
`for` and `expr` per environment. No PII in labels.

## Verify against a real run

```bash
go run ./cmd/agentid quickstart --out /tmp/qq
curl -s http://127.0.0.1:8080/metrics | grep agentid_
```

The quickstart run exercises allow+deny and renders all six signals.
