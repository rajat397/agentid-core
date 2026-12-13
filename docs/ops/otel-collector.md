# OpenTelemetry collector wiring

When `otel_endpoint` is set in the wrapper config, the gate emits one
OTLP/JSON span per gate decision (best-effort: export failures never
affect decisions). Spans carry the DEVELOPMENT-schema attributes plus
`agentid.receipt_id` when a receipt exists. The gate ships emission
only — dashboards, alert rules, and backend choice are yours.

Point `otel_endpoint` at your collector's OTLP/HTTP traces URL
(`http://collector:4318/v1/traces`). Minimal collector config:

```yaml
# otel-collector.yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch: {}
exporters:
  debug:
    verbosity: basic
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [debug]   # replace with your backend (jaeger/tempo/…)
```

Swap `debug` for your trace backend exporter. Useful starting queries
once flowing: deny-rate by `agentid.` attributes, decision latency from
span duration, and sampling to receipt ids via `agentid.receipt_id`.
No dashboard definition ships in this repository; treat any example
query as a starting point to validate against your own traffic.
