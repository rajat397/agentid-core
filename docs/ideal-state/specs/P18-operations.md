<!-- Normative spec P18. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P18. Operations are bounded and fail closed

**Rev 2026-12-26 (P18-A):** shipped: outcome-split decision latency + separate downstream latency metrics (deny number never merged with downstream time); overload shedding (MaxConcurrentCalls semaphore, OP-E002 explicit receipted denials, default 128); HTTP server header/idle timeouts on all gate servers + `downstream_timeout` file config + plain-MCP handler oversize 413; benchgate deny p95 budget assertion in default deny mode (--max-deny-p95-ms default 25; suite modes report only); two-replica shared-store exactly-once falsifier; mixed supported-version sink falsifier. Remaining: error-budget promotion pause (R09 SHOULD), metrics histogram buckets (sum/count shipped), broker queueing (deny shipped), CI benchgate step.

**Impact:** supporting. **Invariants touched:** I7, I1.

## P18.1 Scope and conformance target

This point governs operational behavior: latency budgets, HA, overload, DoS bounds, upgrades, metrics, and the error-budget policy. It does not govern security internals (P19).

Conformers: the **deployment** (operator), the **gate** (shedding, metrics), and the **release engineering** (upgrade path).

## P18.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P18-R01 | MUST | The gate MUST fail closed on policy or status unavailability. | I7 | T-P18-R01 | §F P18 §4 |
| P18-R02 | MUST | The deny-path p95 MUST stay within the local budget (target < 25 ms), and the allow path MUST report downstream time separately, never hidden. | I1 | T-P18-R02 | §F P18 §4 |
| P18-R03 | MUST | Under overload the gate MUST shed load as explicit denials, never as allows. | I7 | T-P18-R03 | §F P18 §4 |
| P18-R04 | MUST | The decision path MUST be horizontally replicable: stateless except through shared stores. | I1 | T-P18-R04 | §F P18 §4 |
| P18-R05 | MUST | An upgrade MUST NOT run two incompatible receipt/format versions without an explicit migration. | I6 | T-P18-R05 | §F P18 §4 |
| P18-R06 | MUST | A broker outage MUST deny or queue per declared policy and MUST NEVER silently allow. | I7 | T-P18-R06 | §F P18 §5 |
| P18-R07 | MUST | A metrics/observability outage MUST NOT change decisions. | I1 | T-P18-R07 | §F P18 §5 |
| P18-R08 | MUST | The gate MUST bound request size, enforce timeouts, and apply rate limits. | I1 | T-P18-R08 | §F P18 §2 |
| P18-R09 | SHOULD | An error-budget policy (target 99.9%/month per replica set) SHOULD exist, and burning it SHOULD pause shadow→enforce promotions. | I1 | T-P18-R09 | §F P18 §2 |
| P18-R10 | SHOULD | The gate SHOULD emit OTel-compatible spans and metrics bound to receipt ids. | I6 | T-P18-R10 | §F P18 §3 |

## P18.3 Data model

Metrics: decision latency histogram by outcome; deny-reason counts; approval latency; paging rate; spool depth; sink lag; anchor staleness; classification drift. `otel_endpoint` OTLP spans bound to receipt ids. Endpoints: `/healthz`, `/metrics` when mounted. Config: timeouts, max request bytes, rate limits.

## P18.4 State machines

Deployment: `single-node → HA` (stateless replicas + shared durable stores); `healthy → degraded` (store partition: bounded-staleness decisions per TTL, then deny) `→ unavailable` (deny/queue per policy). Promotion: `shadow → enforce` gated by error budget; `enforce → shadow` on budget burn or explicit operator action, with a receipt.

## P18.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `OP-E001` | policy/status unavailable | deny |
| `OP-E002` | overload | explicit denial + backpressure |
| `OP-E003` | downstream slow | timeout → `unknown`; separate latency line |
| `OP-E004` | store partition | bounded staleness then deny |
| `OP-E005` | metrics endpoint down | decisions unaffected |
| `OP-E006` | incompatible version during upgrade | refuse; require migration |
| `OP-E007` | broker down | deny or queue per policy |

No error maps to allow.

## P18.6 Security considerations

Mitigated: DoS of the gate as a way to force fail-open pressure (fail closed under pressure), metric leakage (hashed ids, no payloads), resource exhaustion (bounds). Not mitigated: a full outage stops agent work (that is the intended fail-closed consequence), and a compromised host (P19).

## P18.7 Privacy considerations

Spans carry receipt ids and reason codes, not payloads. Metrics MUST NOT contain secrets or personal data; actor identifiers are hashed or pseudonymous.

## P18.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Policy down ⇒ deny with receipt. | A policy-down allow fails. | Status down and policy up: write denied. |
| R02 | Benchgate deny p95 within budget (measured artifact: p95 8.4 ms, n=200, one laptop, 2026-12-12). | A regression above budget fails the benchmark gate. | Allow path latency is reported with downstream time, not merged into the deny number. |
| R03 | Overload produces explicit denials. | A test that observes any allow under overload fails. | Shedding does not drop receipts for the denials it issues. |
| R04 | Two replicas behind a shared store decide consistently. | Replica-local state changing a verdict fails. | A replica restart does not change a verdict for the same inputs. |
| R05 | Upgrade with migration verifies old and new receipts. | An upgrade running two incompatible versions without migration fails. | A v1 verifier receiving v2 refuses (P14-R08). |
| R06 | Broker down ⇒ no downstream calls. | Broker-down allow fails. | Queued requests execute after restart only if still valid (expiry checked). |
| R07 | Metrics down: decisions unchanged. | A metrics failure changing a verdict fails. | Blocking on metrics emission is a bug; async best-effort is required. |
| R08 | Oversized request rejected. | Unbounded read fails. | Slowloris-style timeouts are enforced. |
| R09 | Budget policy pauses promotion. | Promotion during budget burn fails. | Manual override requires a receipt and is labeled. |
| R10 | Spans carry receipt ids. | Spans with payloads fail the privacy check. | OTel endpoint down does not affect decisions (ties R07). |

## P18.9 Conformance profile

`agentid-conformance/P18/v1-core`: P18-R01..R08. `v1-full`: adds R09, R10. Any "HA" claim requires R04 plus a shared store; otherwise the wording is "single-node".

## P18.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P18-R01 | `partial` | Fail-closed on policy unavailable ships (LIMITATIONS F1 scope; control-plane client MaxAge). |
| P18-R02 | `partial` | Local deny path measured p95 8.4 ms (n=200, 10 warm-ups excluded, nearest-rank, loopback, AMD Ryzen 3 3250U laptop, 2026-12-12; artifact `intent-work/agentid-page-revamp/benchmark-2026-12-12/`); the allow-path budget is TBD-with-owner (90-CLOSING open q8). Not a production-signer benchmark. |
| P18-R03 | `shipped` | MaxConcurrentCalls semaphore in handleRPC sheds overload as explicit receipted OP-E002 denials at every entrypoint (MCP/hook/proxy falsified at capacity 1); default 128. |
| P18-R04 | `target` | HA is target (point file §9). |
| P18-R05 | `partial` | `schema_version` migration is chosen but not implemented (LIMITATIONS "Chosen migration"); verifier handles versions partially. |
| P18-R06 | `partial` | Broker-down behavior is fail-closed by construction on wrapped paths; queueing is target. |
| P18-R07 | `partial` | OTel emission is async best-effort and failures never affect decisions (LIMITATIONS "OTel emission") - this one is essentially honored; broader metrics outage behavior is not tested. |
| P18-R08 | `partial` | Request-size caps (1MiB MCP/verify/gateway, 64KiB hook/status-push), downstream timeouts (config + client), HTTP header/idle server timeouts on all gate servers, and concurrency shedding (R03) ship. Remaining: per-source rate limiting beyond the concurrency bound; slowloris during body read on plain handlers bounded by Go server defaults only. |
| P18-R09 | `target` | Error budget policy is design. |
| P18-R10 | `partial` | Opt-in OTel OTLP spans ship; span schema is DEVELOPMENT status (LIMITATIONS "OTel emission"). |

## P18.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Downstream-included allow-path latency budget and harness? | Evidence-plane | Needed before roadmap step 5. |
| 2 | Which HA store backs the chain append (single-writer vs CAS)? | Gate/persistence | HA design. |
| 3 | DoS model (request size, concurrency, auth)? | Security/platform | Threat model update (P19). |

---
