<!-- Normative spec P12. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P12. Concurrency, replay and crashes are safe

**Rev 2026-12-22:** per-action consumption is explicit even under a session lease (adversarial review finding 13, with P9-R02).
**Rev 2026-12-26 (P12-A):** shipped: downstream timeout -> first-class `unknown` (CN-E003, no budget release); orphan-intent recovery scanner at wrapper construction (CN-E004 not_executed / CN-E005 unknown from budget evidence); production CN-E007 refusal without durable approval store; N=16 parallel same-approval gate falsifier; claims-scan lint tripwire; real SIGKILL subprocess crash-recovery test; CI -race covers the named P12 concurrency tests incl. the kill-9 subprocess recovery test. Remaining: unified ConsumptionStore interface, durable approval wiring in loader defaults, multi-process append serialization (flock/CAS), structured IntentRecord/started_at. Unified ConsumptionStore interface (Reserve/Commit/Release) shipped for replay-key consumption with Ledger + Durable adapters, conformance-falsified, wired through ValidationOptions/ActOptions/MCPWrapperConfig; budget reservations keep their amount-aware API (documented divergence). Loader auto-wires `approval_store_dir` from wrapper config. Gate migration to a non-ledger ConsumptionStore default remains optional configuration, not a behavior change. Recovery matches result receipts by stamped intent id (`intent_receipt_id`); pre-stamp legacy results do not suppress recovery, so a legacy completed intent may receive one additional evidence-decided recovery receipt at first post-upgrade construction (bounded: stamp and recovery shipped together, no release intervened).

**Rev 2026-12-22 (round 3):** R04, §3 recovery and CN-E004 now agree: consume-without-execute recovers `not_executed` when the intent proves execution never started, otherwise `unknown`; execute-without-result recovers `unknown` (pass-3 P3-12).

**Impact:** core. **Invariants touched:** I1, I4, I6.

## P12.1 Scope and conformance target

This point governs atomic consumption, idempotency, crash consistency and the `unknown` outcome. It does not govern approval authorization (P7) or receipt schema (P13), though it defines the ordering those depend on.

Conformers: the **gate**, the **consumption store**, the **executor**, and the **reconciliation tooling**.

## P12.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P12-R01 | MUST | Approval ids, nonces and budget tokens MUST be consumed atomically in a durable store BEFORE the downstream effect. A session lease, however long-lived, never substitutes for this per-action consumption (P9-R02). | I4 | T-P12-R01 | §D P12 §2 |
| P12-R02 | MUST | N parallel requests holding one approval MUST produce at most one downstream effect (exactly one on the successful path); no two requests may both reach the downstream. | I4 | T-P12-R02 | §D P12 §4 |
| P12-R03 | MUST | A retry with the same nonce MUST be idempotent: the same outcome or `unknown`, never a second effect. | I4 | T-P12-R03 | §D P12 §4 |
| P12-R04 | MUST | The gate MUST follow the ordering: intent (`allowed_pending` receipt) → consume → execute → append result. A crash after consume and before execute MUST recover as `not_executed` when the intent record proves execution never started, and as `unknown` when that cannot be proven; a crash after execute and before the result append MUST recover as `unknown`, never `succeeded`. | I6 | T-P12-R04 | §D P12 §2 |
| P12-R05 | MUST | `unknown` MUST be a first-class outcome for reconciliation and MUST NOT be an automatic retry instruction; no auto-retry after `unknown`. | I6 | T-P12-R05 | §D P12 §2 |
| P12-R06 | MUST | At-most-once MAY be claimed for the authorization side; exactly-once downstream MUST NOT be claimed. | I6 | T-P12-R06 | §D P12 §2 |
| P12-R07 | MUST | If the consumption store is unavailable, consequential actions MUST be denied (fail closed). | I7 | T-P12-R07 | §D P12 §5 |
| P12-R08 | MUST | A nil or disabled consumption store MUST NOT be permitted for consequential actions in production. | I7 | T-P12-R08 | §D P12 §5 |
| P12-R09 | MUST | Receipt append MUST be serialized per chain so no forked chain is produced. | I6 | T-P12-R09 | §D P12 §5 |
| P12-R10 | SHOULD | The suite SHOULD include a kill -9 fault-injection matrix in CI covering crash points between consume/execute/append. | I6 | T-P12-R10 | §D P12 §8 |

## P12.3 Data model

```text
ConsumptionStore
  Reserve(key, ttl) -> (token, ok, err)   // atomic; ok at most once per key
  Commit(token) -> err
  Release(token) -> err
Keys: "nonce:<n>", "approval:<id>:<envelope_digest>", "budget:<key>:<window>"

IntentRecord { receipt_id, envelope_digest, consumed []string, started_at? }
Recovery: consumed with no started_at -> not_executed; started_at without result -> unknown
          (never succeeded, never auto-retried)
```

Backends: file `O_EXCL` + fsync (single host, shipped); SQLite WAL (shipped for approvals); target: a network-safe atomic store for HA (single-writer per fleet or a CAS store).

## P12.4 State machines

Execution: `intent_written → consumed → executing → (executed → result_appended) | (failed → failed_appended) | (unknown → reconciliation)`. `consumed` with no execution after a crash recovers to `not_executed`. `executing` with no result after a crash recovers to `unknown`. `unknown` transitions only by reconciliation with downstream records (never by retry).

## P12.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `CN-E001` | store unavailable | deny consequential |
| `CN-E002` | reserve lost (already consumed) | deny (replay) |
| `CN-E003` | downstream timeout | `unknown`; no auto-retry |
| `CN-E004` | crash between consume and execute | `not_executed` on recovery if execution never started; otherwise `unknown` |
| `CN-E005` | crash between execute and append | `unknown` on recovery |
| `CN-E006` | concurrent append conflict | serialized; retry append only, never the effect |
| `CN-E007` | nil store on consequential production path | refuse/deny |

No error maps to allow.

## P12.6 Security considerations

Mitigated: replay, race, crash-to-skip-receipt, double-spend, ledger tamper (append-only chain). Not mitigated: a compromised store (P19), a downstream that is not idempotent and duplicates on its own retries (outside boundary - hence no exactly-once claim), and multi-region chain merge (deferred, D4).

## P12.7 Privacy considerations

Intent records hold digests, not payloads. Reconciliation records MUST reference downstream ids, not copy their content. Recovery reports are internal operational data.

## P12.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Consume before execute: a downstream call without a consumed token is impossible. | An implementation that executes then consumes is caught by crash injection. | Kill between execute and consume (wrong order) must show the downstream call happened without authorization; the ordering test fails. A session lease reused for a second action without fresh consumption is denied. |
| R02 | N=16 parallel requests, one approval ⇒ at most one downstream call (exactly one on the successful path). | A non-atomic store allows two; the contract test fails. | Two different nonces with the same approval: still one execution. |
| R03 | Retried identical request returns the same outcome, no second call. | A retry that executes twice fails. | Retry after `unknown` returns `unknown`, not a new effect. |
| R04 | kill -9 after consume: recovery `not_executed`; kill -9 after execute: recovery `unknown`. | A recovery that marks `succeeded` after execute-before-append fails. | Chain gap is detectable after a crash during append. |
| R05 | `unknown` recorded with a reconciliation flag. | An auto-retry on `unknown` fails. | `unknown` is never rendered as success in any CLI/JSON view. |
| R06 | Documentation claims at-most-once authorization only. | A doc claiming exactly-once downstream fails the P21 claims test. | Claims gate scans for exactly-once wording without the qualifier. |
| R07 | Store down ⇒ deny. | Store-down allow is caught. | Read-only action under explicit read policy still cannot reserve a budget token for a write. |
| R08 | Production rejects nil store for consequential. | Nil ledger disables replay today (LIMITATIONS F2) - the negative control asserts the target rule rejects it. | Non-production explicit opt-out is labeled. |
| R09 | Concurrent appends produce one chain. | Two writers produce a fork; detector fails. | A fork detected after restart is reported, never silently merged. |
| R10 | Matrix runs in CI. | A crash point that yields `succeeded` fails. | Every crash point has an assertion; an unlisted crash point is a coverage failure. |

## P12.9 Conformance profile

`agentid-conformance/P12/v1-core`: P12-R01..R09. `v1-full`: adds R10. A deployment may claim "safe under concurrency" only with R02/R03/R04 passing against a durable store; otherwise the wording is "serialized in-process".

## P12.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P12-R01 | `partial` | `ConsumeApproval` is atomic under a mutex in memory; optional durable markers and a SQLite approval store ship; not every key is durable before the effect (LIMITATIONS F2, S2-11). |
| P12-R02 | `partial` | In-process: N=16 parallel gate calls with one approval reach downstream exactly once (falsified); budget nonce race falsified. Multi-process/HA still unproven (single-writer deployment assumption). |
| P12-R03 | `partial` | Nonce replay rejection exists (nonce checked in `checkApproval`); idempotent retry semantics are not complete. |
| P12-R04 | `shipped` | Intent -> consume -> execute -> append ordering with orphan recovery at construction: budget evidence in_flight/committed/unresolved -> `unknown` (CN-E005), otherwise `not_executed` (CN-E004); real SIGKILL subprocess falsifier. Direct-Act consumption-before-intent ordering remains a documented decision-layer caveat. |
| P12-R05 | `shipped` | `unknown` is a first-class receipt outcome (timeout CN-E003 + recovery CN-E005); budget hold stays unresolved for reconciliation; no auto-retry on unknown. |
| P12-R06 | `partial` | No exactly-once claim is made (LIMITATIONS repeats "NOT exactly-once downstream"); at-most-once for the authorization side is not proven beyond the narrow replay marker (LIMITATIONS F2). |
| P12-R07 | `partial` | Fail-closed on policy unavailable ships; store-unavailable-specific behavior is not recorded. |
| P12-R08 | `partial` | Production consequential load refuses without durable approval consumption (CN-E007: approval_store_dir or durable workflow); budget-store refusal already shipped. Loader defaults still do not auto-wire approval_store_dir. |
| P12-R09 | `partial` | In-process appends serialize (`Ledger.mu`); sink-backed ledgers take an exclusive cross-process file lock, sync the tail, and conflict signed stale appends (CN-E006, retry-append-only with re-sign in `appendDownstreamResult`) — two-instance single-host falsifier. Multi-region/CAS merge remains deferred (D4). |
| P12-R10 | `partial` | Real SIGKILL subprocess crash-recovery falsifier + simulated crash-point recovery tests; CI -race covers P12 concurrency tests. Full matrix (every crash point incl. torn append) remains. |

## P12.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Which HA-safe store is the target (CAS KV, Postgres advisory locks, single-writer log)? | Gate/persistence | HA design review. |
| 2 | How is `unknown` reconciled with the downstream's own records (`agentid_mismatch`)? | Evidence | Reconciliation design. |
| 3 | Is a nil ledger ever allowed in production for reads only? (Design: no for consequential.) | Gate | Production profile review. |

---
