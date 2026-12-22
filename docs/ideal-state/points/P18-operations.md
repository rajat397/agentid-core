<!-- Ideal-state point P18. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P18. Operations are bounded and fail closed

**Impact:** supporting. **Invariants touched:** I7, I1.

### 1. Context and root
A safety control that becomes unavailable must not become permissive, and it must not become a page factory. Root: availability is bought with bundles, TTLs and capacity planning, never with permissive fallbacks; and the latency budget is a product property because it sits between an agent and its work.
Today [P]: local deny path measured p95 8.4 ms (n=200, one laptop, 2026-12-12); 8-way concurrency suite artifact; HA is a target; OTel emission is opt-in; no production QPS proof.

### 2. Target behavior
- A p95 latency budget for the decision path (deny <25ms local target; allow path reported separately with downstream time, never hidden).
- HA self-hosted deployment (stateless gate replicas + shared durable stores).
- OTel-compatible spans and metrics; capacity limits; upgrade/migration paths; DoS resistance (bounded request size, timeouts, rate limits).
- A broker outage denies or queues per declared policy; it never silently allows.
- Error budget: 99.9%/month per replica set (target); burning it pauses shadow→enforce promotions.

### 3. Interfaces and data model
Metrics: decision latency histogram by outcome, deny-reason counts, approval latency, paging rate, spool depth, sink lag, anchor staleness, classification drift. `otel_endpoint` OTLP spans bound to receipt ids. `/healthz`, `/metrics` (when mounted). Timeouts, max request bytes, rate limits.

### 4. Invariants
- **O1** Fail closed on policy/status unavailable.
- **O2** The deny-path p95 stays within the local budget; the allow path reports downstream time separately.
- **O3** Under overload, the gate sheds load as explicit denials, never as allows.
- **O4** The decision path is horizontally replicable (stateless except via shared stores).
- **O5** An upgrade never runs two incompatible receipt/format versions without an explicit migration.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Broker down | Agents lose access (no ambient fallback) |
| Overload | Explicit denials, backpressure |
| Downstream slow | Timeout → `unknown`, separate latency line |
| Store partition | Bounded-staleness decisions per TTL, then deny |
| Metrics endpoint down | Decisions unaffected (observability is not in the decision path) |

### 6. Security and privacy
Threats: DoS of the gate as a way to force fail-open pressure, metric leakage, resource exhaustion. Answers: fail closed under pressure, bounded inputs, rate limits, metrics without secrets (hashed ids). Privacy: spans carry receipt ids and reason codes, not payloads.

### 7. Acceptance tests
Positive: a load test at fleet QPS shows p95 within budget and zero fail-open decisions; a failure-injection run (gate down) shows no downstream calls.
**Negative controls:** under overload with policy unavailable, the count of allows must be zero (a test asserting allows under pressure must fail); a metrics outage must not change decisions.

### 8. Rollout slices
S1: latency histograms + deny-reason metrics. S2: load-shedding with explicit denials. S3: HA replicas + shared store. S4: DoS bounds + upgrade runbook. S5: error-budget policy wired to promotion gates.

### 9. Today vs target
Today [S]/[P]: measured local deny p95 8.4 ms; concurrency suite; opt-in OTel; HA/stores target; no production fleet measurement; allow-path budget TBD-with-owner.

### 10. Open questions
- What is the downstream-included allow-path latency budget and harness? *Owner: evidence-plane. Needed before step 5.*
- Which HA store backs the chain append (single-writer vs CAS)?
- What is the DoS model (request size, concurrency, auth)?

---
