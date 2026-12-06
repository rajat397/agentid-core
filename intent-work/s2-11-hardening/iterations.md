# Iterations log — S2-11 hardening

## Pass 0 — intent + source read
- Read `sqlite_ledger.go`, `ledger.go`, `types.go`, `sqlite_ledger_test.go`, `docs/LIMITATIONS.md`, roadmap, prior intent-work. Baseline `go test -run S2_11` GREEN.
- Bottleneck: honest scope; named gaps independent; need smallest complete pick.

## Pass 1 — empirical scratch (RED→GREEN), no repo changes
Scratch `/tmp/opencode/ledgercheck`, modernc.org/sqlite v1.64.0, file WAL DB.
- **triggers RED**: no trigger → `UPDATE json`, `UPDATE prev_hash`, `DELETE` all nil. **GREEN**: two `BEFORE UPDATE/DELETE RAISE(ABORT,'append-only')` triggers → `constraint failed: append-only (1811)`.
- **pragma readback**: `journal_mode=wal`, `synchronous=2`; fresh second conn on same WAL file `wal`/`2`; `SetMaxOpenConns(1)` `wal`/`2`. Currently works; unverified; per-conn caveat.
- **concurrency**: 2 conns both prev=genesis + WAL + busy_timeout → deferred `BEGIN` = `SQLITE_BUSY`; `BEGIN IMMEDIATE` = both ok; fork needs in-txn head re-check (absent in current code).
- **full field**: `Body()` excludes id/issued_at/signature_alg/signatures; stored id/prev_hash cols unchecked; only json read.
- **unknown commit**: commit-before-ack true; commit-error applied-or-not unknown; no reconcile; not empirically triggerable on local FS.

## Measurement audit (self-check)
- Independent check: empirical scratch independent of repo tests; no circular ground truth. NOT measuring exactly-once (explicitly out of scope). No cache artifacts. Rerunnable. Repo untouched. **Caveats**: concurrency/fork reasoned from code + small 2-conn test, not a soak; unknown-commit not empirically triggered; full-field breaking-change risk assessed by reading, not a migration dry-run; single-process assumption; `check-claims`/`check-limitations` not run because no repo edit made.

## Score vs acceptance criteria
- Pick one smallest-complete slice not exactly-once: PASS (triggers).
- Evidence-based comparison of triggers/pragma/concurrency/full-field/unknown-commit: PASS.
- Not overclaiming (tamper-resistant/exactly-once/atomic-cross-system/full-S2-11): PASS.
- Implemented in repo: NOT DONE — recommendation + sandbox proof only; awaits confirmation. Honest.
- Adversarial review: see final + `intent-work/s2-11-hardening/`.

## Remaining gaps (named, not fixed)
- pragma readback; concurrency (BEGIN IMMEDIATE + busy_timeout + in-txn head check); full field coverage; unknown-commit; tamper-resistance; exactly-once; atomic cross-system; full S2-11; multi-process.

## Limiting factor now
Implementation of the chosen slice (and running repo gates) requires explicit confirmation; no repo edit made. Not a technical bottleneck; a scope/authority gate.

## Reconciliation (applied after recommendation)
- Production `agentid-core` WAS subsequently modified: append-only DB triggers; `busy_timeout=5000`; concurrency test; `LIMITATIONS`. 
- `BEGIN IMMEDIATE` NOT implemented; plain `db.Begin`; not no-`SQLITE_BUSY`/full concurrency; not tamper-resistant; not full S2-11; NOT exactly-once. 
- Recommendation-only sections above retained as history, not current state.
