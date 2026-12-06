# Direction — S2-11 partial hardening

## The question, answered
**Smallest complete next slice, NOT exactly-once: add DB-level append-only triggers.** One slice. Do not bundle.

Current `SQLiteLedger` says "append-only" but enforces it **only at the Go API**; any holder of the `ledger.db` file can `UPDATE`/`DELETE`, including `prev_hash`. We verified UPDATE/DELETE currently succeed and `VerifyChain` does **not** catch `prev_hash`-column or `id`-column tampering (only JSON is read; only `Body()` is hashed; `id`/`issued_at`/`signatures` not in `Body()`).

**Recommendation**: add two SQLite triggers at table creation:

```sql
CREATE TRIGGER receipts_no_update BEFORE UPDATE ON receipts
  BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER receipts_no_delete BEFORE DELETE ON receipts
  BEGIN SELECT RAISE(ABORT, 'append-only'); END;
```

Verified empirically: UPDATE/DELETE then return `constraint failed: append-only (1811)`. Smallest diff (DDL only, no API change, no concurrency redesign, no hashing change, no error-semantics change), independently verifiable with one test, orthogonal, honest.

## Why not the others (smallest-complete ranking)
| Slice | Gap it closes | Why not the pick now | Rank |
|-------|---------------|----------------------|------|
| **triggers** | not DB-trigger-backed append-only | **chosen**: ~3 lines DDL + 1 test; closes gap fully; also blocks `prev_hash`/`id` column tampering; keeps "not tamper-resistant" | 1 |
| pragma readback | WAL+FULL attempted not readback | real honesty gap; currently works on this driver+FS; bigger (pooled per-connection + `SetMaxOpenConns` + verify `wal`+`2`); no current bug; **defer** | 2 |
| concurrency | not BEGIN IMMEDIATE proof | REAL bug (SQLITE_BUSY / chain fork risk) BUT needs `BEGIN IMMEDIATE` + `busy_timeout` + in-txn head check + tests; not smallest; **defer** | 3 |
| full field | not full field coverage | stored-column cross-check + roundtrip is small; **extending `Body()` hash is breaking**; can ride on triggers; **defer** | 4 |
| unknown commit | not unknown-commit | `UnknownCommit` + reconcile-by-id; rare on local SQLite; honesty not frequency; **defer** | 5 |

## Explicitly NOT claimed / NOT exactly-once
- **Not exactly-once downstream.** A durable local append-only receipt ≠ downstream execution; S2-11 local ledger; no atomic cross-system (that's S2-03 separate receipts + later reconciliation). Unchanged.
- **Not tamper-resistant.** Triggers block `UPDATE`/`DELETE` via SQL on a writable DB; anyone can `DROP TRIGGER`, replace the file, or write a new `INSERT`. `VerifyChain` remains required; tamper-**evidence**, not tamper-**proof**. `docs/LIMITATIONS.md` "not claimed tamper-resistant" stays.
- No new claims about WAL readback, `BEGIN IMMEDIATE`, full field coverage, or unknown commit — those remain named partials until their own slices.

## Acceptance criteria (smallest complete; TDD RED→GREEN)
1. **RED test**: on an opened `SQLiteLedger`, raw `UPDATE receipts SET json=...` returns error; raw `UPDATE receipts SET prev_hash=...` returns error; raw `DELETE FROM receipts ...` returns error. (Currently nil → RED.)
2. `INSERT` + `AppendReceipt` still work; `Load`/`Rebuild`/`VerifyChain` unaffected; existing `TestS2_11_SQLiteLedgerDurableRestart` stays GREEN; duplicate-id still rejected; commit-before-ack unchanged.
3. Triggers created `IF NOT EXISTS`; idempotent reopen; works on fresh + existing DB.
4. `docs/LIMITATIONS.md` S2-11 line narrowed: replace "not DB-trigger-backed" with "DB-trigger-backed append-only (no UPDATE/DELETE); NOT tamper-resistant (triggers droppable; VerifyChain still required)"; everything else on the line stays partial; `scripts/check-claims.sh` + `scripts/check-limitations.sh` stay green.
5. **Not exactly-once**; no new atomicity claims.

## Sandbox proof (not applied to repo)
Empirical scratch at `/tmp/opencode/ledgercheck`: RED (B1/B2/B3 nil) → GREEN (C1/C2 `append-only` 1811) with the two triggers; baseline `go test -run S2_11` GREEN; pragma readback + concurrency probes recorded in `findings.md`. Production `agentid-core` source **not modified**; recommendation + acceptance only. Implementing the slice = a separate confirmed step.

## Rejected
- Bundle triggers+pragma+concurrency ("triggers + pragma readback + concurrency" as one slice): violates smallest-complete; separate risk profiles; separate tests. Ship triggers first.
- Extending hash `Body()` for full field coverage: breaking change to signed bytes + chain verification; not smallest; separate migration.
- Claiming exactly-once / atomic cross-system / full tamper-resistance / full S2-11: contradicts honest `LIMITATIONS`.
- Pure in-memory: doesn't address durable S2-11.

## Limiting factor
The binding constraint is **honest scope**: S2-11 is partial; the named gaps are independent; picking the smallest independently-verifiable one (triggers) advances a real hole without importing concurrency or hashing risk. No single slice closes S2-11; exactly-once is explicitly out.
