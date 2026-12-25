<!-- Ideal-state point P4. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

**Implementation status:** the 2026-12-22 "Today" notes below are the design snapshot; current implementation status is in `../specs/P04-authority-lifecycle.md` §P4.10 and `../IMPLEMENTATION.md` (P4-A through P4-D).

## P4. Authority has a lifecycle

**Impact:** supporting (load-bearing for P8's "why bother"). **Invariants touched:** I1, I6.

### 1. Context and root
A credential that outlives its task is standing authority - the root problem in miniature. Root: authority must be structural (expiry), revocable (status), rotating (keys), reviewed (recertification), and interruptible (kill switch, break-glass), with the staleness of each bound declared.
Today: expiry is structural; status-list revocation is partial with opt-in `status_file` live refresh; mandate/profile changes need restart; anchoring is operator-scheduled [P].

### 2. Target behavior
- Structural expiry everywhere (delegations, approvals, leases, sessions).
- Immediate revocation in the defined sense: the next call is denied, bounded by the declared max-age; status lists + short-lived tokens + push where available.
- Key rotation without downtime (overlap window), periodic recertification, break-glass with receipts and review, kill switch per agent and per mandate.
- An offline bundle states the status age it relies on (conflict C2).

### 3. Interfaces and data model
```go
type StatusList struct { Issuer, Version uint64; ValidUntil time.Time; Bitmap []byte; Signature }
type RevocationEntry struct { Subject string; Reason string; EffectiveAt time.Time }
type Lease struct { ID, System string; Scopes []string; IssuedAt time.Time; TTL time.Duration; RevokedAt *time.Time }
type KillSwitch struct { Scope string /* agent:<id>|mandate:<digest>|fleet */; ActivatedAt time.Time; By string }
type BreakGlassGrant struct { ID string; Scope string; Justification string; DualSignatures []Signature; ExpiresAt time.Time; ReviewReceiptID string }
```
Effective revocation-visibility bound = bundle TTL + status max-age + clock skew (HLD target: 15m + 5m + 30s ≈ 20.5m; tunable per mandate). Push is an optimization with the same contract; pull is the floor.

### 4. Invariants
- **L1 Next-call semantics:** every consequential call consults status within max-age, or is denied.
- **L2 No cache extends a revocation beyond the declared bound.**
- **L3 Status versions are monotonic:** an older status list is rejected (rollback resistance).
- **L4 Rotation overlap is tested:** retired keys verify only inside the overlap.
- **L5 Break-glass is explicit, expiring, dual-controlled and post-hoc reviewed** - never a silent fail-open.
- **L6 Kill switch denies all scopes beneath it, with receipts.**

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Status source unavailable | Deny write/spend; reads per mandate policy |
| Status stale beyond max-age | Deny consequential |
| Status list rolled back | Reject (version monotonic) |
| Push missed | Pull fallback; bound still holds |
| Clock skew | Bounded window; anchors make it evident after the fact |
| Kill switch activated | Deny with receipt naming the switch |
| Signer down | No signed receipt can be minted - stated gap (HLD §4.9), target: queue an unsigned decision record |
| Break-glass expired | Deny; review receipt required before closure |

### 6. Security and privacy
Threats: stolen long-lived token, unrevoked departed employee, revocation-list privacy (reveals targets), compromised revocation key, replay of an old status list. Answers: short TTLs, signed status with monotonic versions, privacy-preserving bitmap, status anchored externally, kill switch as a signed control action with receipt. Break-glass is the classic insider hole: dual control + post-hoc review + receipts, and it is never silent.

### 7. Acceptance tests
Positive: revoke mid-session → the next call is denied with a receipt; rotation with overlap keeps verification working; kill switch denies; expired approval denies.
**Negative controls:** with the status store disabled, the gate must deny consequential (not allow); a status token older than max-age must be rejected; a rolled-back status version must be rejected; a break-glass grant without the second signature must be refused.

### 8. Rollout slices
S1: status lookup per call with the declared max-age (wire the existing tokens). S2: mandate/profile hot-reload without restart. S3: kill switch (agent, mandate). S4: push channel. S5: recertification reminders + break-glass review receipts.

### 9. Today vs target
Today [S]/[P]: expiry structural; status-list partial + `status_file` mtime refresh; `MaxStatusAge`/clock skew in the profile where wired; mandate/profile reload requires restart; anchoring operator-scheduled; no combined bound claimed.

### 10. Open questions
- Push vs pull per deployment (owner: control-plane; before roadmap step 7).
- How does the wrapper hot-reload a fetched pack without dropping in-flight decisions? *Owner: gate. Needed before HA.*
- Is the kill switch itself revocable with receipt, and who can activate it? (Dual control for re-enable?)

---

# C. The actors (P5-P7)
