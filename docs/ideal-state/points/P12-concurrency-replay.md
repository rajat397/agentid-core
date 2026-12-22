<!-- Ideal-state point P12. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P12. Concurrency, replay and crashes are safe

**Impact:** core. **Invariants touched:** I1, I4, I6.

### 1. Context and root
An authorization that can be spent twice is not an authorization. Parallel tool calls, retries, and crashes are the three ways one approval becomes two executions or one execution becomes a false receipt. Root: consumption of approvals, nonces and budgets must be atomic and durable before the effect, and a crash must leave a truthful state - `not_executed` or explicit `unknown` - never a silent success.
Today [P]: `ConsumeApproval` is atomic under a mutex in memory; optional durable file markers (`O_EXCL`) and a separate SQLite approval store ship; a nil ledger disables replay protection; MCP serializes the `Act` receipt append; the downstream call is outside the lock; no `unknown` outcome status ships; not exactly-once (stated everywhere).

### 2. Target behavior
- Atomic consumption of approval ids, nonces and budget tokens in a durable store, before the downstream effect.
- No double-spend under parallel requests; idempotent retries (same nonce ⇒ same outcome, never a second effect).
- Crash consistency: write intent (`allowed_pending` receipt) → consume → execute → append result. A crash after consume but before execute yields `not_executed` or `unknown`; a crash after execute but before the result append yields `unknown`, never `succeeded`.
- `unknown` is a first-class outcome for reconciliation, not a retry instruction.
- At-most-once for the **authorization** side is claimed; exactly-once downstream is not (DDIA; HLD D9).

### 3. Interfaces and data model
```go
type ConsumptionStore interface {
    Reserve(key string, ttl time.Duration) (token string, ok bool, err error) // atomic
    Commit(token string) error
    Release(token string) error
}
// Keys: "nonce:<n>", "approval:<id>:<envelope_digest>", "budget:<key>:<window>"
type IntentRecord struct { ReceiptID string; EnvelopeDigest string; Consumed []string; StartedAt time.Time }
// Recovery: intents without results -> outcome unknown (never succeeded, never auto-retried).
```
Backends: file `O_EXCL` + fsync (single host, shipped), SQLite WAL (shipped for approvals), target: a network-safe atomic store for HA (single-writer per fleet or a CAS store).

### 4. Invariants
- **K1** N parallel requests with one approval execute exactly one downstream call.
- **K2** Consumption is atomic: a reserve either succeeds once or fails; a store that returns ok twice for the same key violates the contract.
- **K3** A crash yields a truthful receipt: `not_executed` or `unknown`, never `succeeded` without an executed downstream record.
- **K4** Retry with the same nonce is idempotent: same outcome or `unknown`; never a second effect.
- **K5** Budget reserve/commit is atomic across ancestors (P2 AT3).

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Store unavailable | Deny consequential (fail closed) |
| Crash between consume and execute | `not_executed` (no downstream call) on recovery |
| Crash between execute and result append | `unknown` + reconciliation flag (never succeeded) |
| Crash during result append | Chain gap detectable; receipt repaired or marked unknown |
| Concurrent append | Serialized per fleet; no forked chain |
| Downstream timeout | `unknown`; no auto-retry |
| Nil/disabled store | Not permitted for consequential in production (design rule) |

### 6. Security and privacy
Threats: replay, race, crash-to-skip-receipt, ledger tamper, double-spend. Answers: durable atomic consumption, intent/result separation, chain append-only, `unknown` honesty. Privacy: the intent record holds digests, not payloads.

### 7. Acceptance tests
Positive: N=16 parallel requests, one approval ⇒ exactly one downstream call counted at the mock downstream; after kill -9 mid-flight, restart shows a receipt with `unknown` or `not_executed`, never `succeeded`; a retried identical request returns the same outcome without a second downstream call.
**Negative controls:** run the same suite against a deliberately non-atomic store (returns ok twice) - the contract test must **fail**; a crash simulated between execute and append must produce `unknown`, and a test asserting `succeeded` there must fail.

### 8. Rollout slices
S1: `unknown` outcome status + reconciliation report. S2: durable consumption for approvals/nonces/budgets in the shipped stores. S3: intent/result write-ahead with crash recovery. S4: HA-safe network store (single-writer or CAS). S5: fault-injection suite (kill -9 matrix) in CI.

### 9. Today vs target
Today [S]/[P]: in-memory mutex serialization; optional durable markers; SQLite approval store; nil ledger disables replay; no `unknown`; S2-03 result receipts partial; not exactly-once; no crash-absolute guarantee (LIMITATIONS F2, S2-03, S2-11).

### 10. Open questions
- Which HA-safe store is the target (CAS KV, Postgres advisory locks, single-writer log)? *Owner: gate/persistence; needed before HA.*
- How is `unknown` reconciled with the downstream's own records (P13's `agentid_mismatch`)? *Owner: evidence.*
- Is a nil ledger ever allowed in production for reads only? (Design says no for consequential.)

---

# E. Evidence (P13-P15)
