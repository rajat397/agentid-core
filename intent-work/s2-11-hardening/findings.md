# Findings — S2-11 hardening research

Confidence grades: high = read primary source + ran empirical check; medium = source only. Scratch reproduction: `/tmp/opencode/ledgercheck` (no repo changes).

## KNOWN (source)
- **S2-11 current state** (`internal/agentid/sqlite_ledger.go`, `docs/LIMITATIONS.md` L54-55): `SQLiteLedger` append-only **API** (no update/delete methods); **not DB-trigger-backed**; **not claimed tamper-resistant**; `PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL` **attempted not readback**; `receipts(seq AUTOINCREMENT, id UNIQUE, json, prev_hash)`; **plain `db.Begin()` deferred txn + UNIQUE id (not `BEGIN IMMEDIATE` proof)**; **commit-before-ack (not unknown-commit)**; `Load ORDER BY seq` + `Rebuild` → `VerifyChain` on restart (**not full field coverage**); **NOT exactly-once downstream; no atomic cross-system; not full S2-11.**
- **AppendReceipt** does NOT validate `r.PrevHash` against current chain head inside the transaction; it inserts caller-supplied `prev_hash`; no `busy_timeout`; no `db.SetMaxOpenConns`. UNIQUE `id` is the only DB constraint.
- **VerifyChain** (`internal/agentid/ledger.go` L84): checks `prev_hash` links + signatures over `Body()`. `Receipt.Body()` (`types.go` L101) **excludes `id`, `issued_at`, `signature_alg`, `signatures`**. Stored `receipts.id` / `receipts.prev_hash` columns are **not cross-checked** against JSON; only `json` column is read on `Load`. "not full field coverage" = partially explained.
- **Driver**: `modernc.org/sqlite v1.64.0`, Go `database/sql` pool. `PRAGMA synchronous` is **per-connection** and not persistent; `PRAGMA journal_mode=WAL` **is persistent** in the DB file. `synchronous` default read back = `2` (FULL) on this driver.
- Roadmap S2-11 [P1/F9,F14] "Durable append-only ledger + WAL/atomic + auto evidence"; S2-11 underpins S2-02/03/05/09/12; NOT exactly-once. (`agent-identity/.../stage-2-roadmap.md`)
- Prior S2-11 slice + intent-work artifacts exist (`Downloads/intent-work`, `agentid-core/intent-work`): base slice = durable append-only + WAL/FULL + commit-before-ack + UNIQUE + restart verify, NOT exactly-once. This run = **partial hardening of that slice**.

## Empirical (scratch, high confidence; no repo changes)
- **triggers**: without triggers `UPDATE json`, `UPDATE prev_hash`, `DELETE` all succeed (nil error); with `BEFORE UPDATE`/`BEFORE DELETE ... RAISE(ABORT,'append-only')` triggers both return `constraint failed: append-only (1811)`.
- **pragma readback**: after current sequence, `PRAGMA journal_mode`=`wal`, `PRAGMA synchronous`=`2`; fresh second handle on same WAL file also `wal`/`2`; `SetMaxOpenConns(1)` readback `wal`/`2`. **Currently happens to work on this driver+FS; nothing verifies it.** Per-connection + per-open ordering caveat remains.
- **concurrency**: two connections both reading head then inserting `prev_hash=genesis`, WAL + busy_timeout: **deferred BEGIN** → one `SQLITE_BUSY` (database is locked); **BEGIN IMMEDIATE** → both succeed. But fork occurs if `prev_hash` isn't re-checked against actual current head inside the serialized txn; **current code does not check.** Confirms "not BEGIN IMMEDIATE proof."
- **unknown commit**: commit-before-ack holds (`tx.Commit()` returns; ack after). A `tx.Commit()` **error** does not reveal whether SQLite applied the commit; no `UnknownCommit` type; no reconcile-by-id. (Code read; hard to trigger on local FS; high-honesty gap, low frequency.)

## Assumptions (ASSUMED)
- Single local process; no multi-process/network writer for this slice.
- Concurrent-append *correctness* (no fork) NOT required for the triggers slice; concurrency is a later slice.
- No hash-coverage change (would break existing signed chains).
- "full field coverage" interpreted as verify-what's-stored + roundtrip, NOT extending `Body()` hash.
- Unknown-commit is honesty/error-taxonomy, not a frequency claim.

## Unverified / contradicts
- Could not empirically trigger `tx.Commit()` error applying-then-erroring on local file; reasoning is honest-gap, not observed bug. (medium)
- Fresh-conn `synchronous` test relied on driver default=2; explicit per-conn set not yet proven across a contended pool. (medium; belongs to later readback slice)
- No contradiction of source; prior direction (base slice NOT exactly-once) consistent.

## Sources
- `/home/rajat/agentid-core/internal/agentid/sqlite_ledger.go`, `ledger.go`, `types.go`, `sqlite_ledger_test.go`, `durable_approval.go`, `docs/LIMITATIONS.md`, `docs/PROGRAM-STATE.md`.
- `/home/rajat/agent-identity/docs/PROGRAM-STATE.md`, `agent-identity/intent-work/brutal-review/stage-2-roadmap.md`.
- Scratch `/tmp/opencode/ledgercheck`. SQLite semantics: triggers `RAISE(ABORT)`; WAL persistent; `synchronous` per-connection default FULL; deferred vs `BEGIN IMMEDIATE`; `SQLITE_BUSY`. (verified empirically; not external web)
