<!-- Normative spec P4. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P4. Authority has a lifecycle

**Rev 2026-12-22:** signer-down now denies consequential actions instead of "not silently allowing"; `VALID_AT_DECISION_TIME` is defined as refusing only the authority-now claim (adversarial review findings 2, 9).

**Rev 2026-12-22 (round 2):** `Lease` is cross-referenced to its canonical definition in P9 §3; kill-switch actors use the shared `PrincipalRef` from P5 §3 (re-review N2).

**Rev 2026-12-22 (round 3):** R05 scopes the retired-key overlap to online current-authority checks (offline historical verification uses pinned published keys); R07 makes the kill-switch receipt subject to P13-R01(a) (pass-3 P2-3, P2-4).

**Rev 2026-12-24 (P4-B):** R06/R07/R08/R10 implemented as scoped in §P4.10 (break-glass gate consumption is defined there); R11 audited — ingestion seam shipped, no network transport in core.

**Rev 2026-12-25 (P4-D):** completed the documented partials: one uniform live-status contract shared by the MCP gate, lease broker and approval review (URI-bound), monotonic version required on every stateless/archived verification path, and an authenticated HTTP push transport with the same signed/monotonic/bounded contract as pull.

**Rev 2026-12-25 (P4-C):** adversarial review findings F1–F13 fixed: lifecycle receiving/keeping authority requires pinned keys (path in `mcp.json` `lifecycle_trusted_keys`, compile flags to stamp lifecycle dirs/keys), break-glass consumption re-verifies signatures and fails closed on corrupt state, dual-control distinctness binds to the authenticated `Signature.Kid` + pinned key, reload copies the serving status pin and re-checks it atomically with `RefreshStatus`,  recertification anchors on a separate `mandate_issued_at`, MCP stamps `mapping.Effect`, break-glass records role/TTL/receipt obligation, recertification gates write+side_effect, offline status report corrections, `RevocationBound()` unbounded sentinel, `agentid lifecycle` operator CLI, recert decision semantics, and extra falsifier tests. P4-R02/R03/R04/R11 partials remained at that point and are closed in P4-D above.

**Impact:** supporting (load-bearing for P8's "why bother"). **Invariants touched:** I1, I6.

## P4.1 Scope and conformance target

This point governs expiry, revocation, rotation, recertification, kill switch and break-glass for every authority object (mandate, delegation, approval, lease, session, key, status list). It does not govern who approves (P7) or how evidence is retained (P15).

Conformers: the **gate**, the **broker** (leases), the **status-list issuer/consumer**, and **key-custody operations** (`rotate`, kill-switch controls).

## P4.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P4-R01 | MUST | Every authority object (mandate, delegation, approval, lease, session) MUST carry a structural expiry; an object without expiry MUST be rejected at load/issue. | I7 | T-P4-R01 | §B P4 §2 |
| P4-R02 | MUST | Every consequential call MUST consult status within the declared max-age or MUST be denied. A revoked or expired object stops the next call, not the next session. | I1 | T-P4-R02 | §B P4 §4 |
| P4-R03 | MUST | No cache may extend a revocation beyond the declared bound, where the effective bound is bundle TTL + status max-age + clock skew (HLD target ≈ 20.5 min, tunable per mandate). Push MAY shorten it; pull is the floor. | I1 | T-P4-R03 | §B P4 §3 |
| P4-R04 | MUST | Status-list versions MUST be monotonic; a status list older than the last accepted version MUST be rejected (rollback resistance). | I6 | T-P4-R04 | §B P4 §4 |
| P4-R05 | MUST | Key rotation MUST support an overlap window, and a retired key MUST serve online current-authority checks only inside that overlap; a rotation record MUST be signed and re-verifiable after the fact. Offline historical verification (P14) is outside this bound: it verifies past signatures against pinned published keys, including keys retired since, and reports them as historical, never as current authority. | I6 | T-P4-R05 | §B P4 §4 |
| P4-R06 | MUST | Break-glass MUST be explicit, scoped, expiring, dual-controlled, and post-hoc reviewed with a review receipt before closure. It MUST NOT be a silent fail-open. | I7 | T-P4-R06 | §B P4 §4 |
| P4-R07 | MUST | A kill switch MUST exist per agent and per mandate; activation MUST deny every scope beneath it and every denial MUST carry a receipt naming the switch (the receipt is subject to P13-R01(a) when the signer is down; the denial stands regardless). | I1 | T-P4-R07 | §B P4 §4 |
| P4-R08 | MUST | An offline bundle MUST state the status age it relies on and MUST distinguish historical validity from current authority: past max-age it reports `VALID_AT_DECISION_TIME` with the age, never "currently valid authority". `VALID_AT_DECISION_TIME` refuses only the authority-now claim; it never invalidates the historical decision record, and it is never rendered as current authority (P14-R06). | I6 | T-P4-R08 | §B P4 §2, §A.5 C2 |
| P4-R09 | MUST | When the status source is unavailable, write/spend MUST be denied; reads MAY proceed only under an explicit mandate read policy. | I7 | T-P4-R09 | §B P4 §5 |
| P4-R10 | MUST | A mandate past its recertification window MUST be treated as `recert_due` and consequential actions under it MUST require re-approval per the mandate's lifecycle rules. Recertification decisions MUST be recorded. | I2 | T-P4-R10 | §B P4 §2 |
| P4-R11 | SHOULD | Status distribution SHOULD support a push channel where the deployment provides one, with the same contract as pull (monotonic versions, signed, bounded age). | I1 | T-P4-R11 | §B P4 §8 |

## P4.3 Data model

```text
StatusList
  issuer string REQUIRED | version uint64 REQUIRED | valid_until time REQUIRED
  bitmap []byte REQUIRED (privacy-preserving: hashed subjects)
  signature Signature REQUIRED

RevocationEntry
  subject string REQUIRED (opaque hashed id) | reason string REQUIRED | effective_at time REQUIRED

Lease
  // canonical definition in P9 §3 (P9-R04 owns the TTL bound); this point applies
  // P4-R01 (structural expiry), P4-R02/R03 (status) and P4-R05 (overlap) to it

KillSwitch
  scope string REQUIRED (agent:<id> | mandate:<digest> | fleet)
  activated_at time REQUIRED | by PrincipalRef REQUIRED (P5 §3)
  re_enabled_at *time OPTIONAL | re_enabled_by PrincipalRef OPTIONAL (P5 §3)

BreakGlassGrant
  id string REQUIRED | scope string REQUIRED | justification string REQUIRED
  dual_signatures []Signature REQUIRED (≥ 2 distinct) | expires_at time REQUIRED
  review_receipt_id string CONDITIONAL  REQUIRED before closure
```

Rotation record: `retired/<kid>.rotation.json` with old/new kid, overlap boundary, operator, reason, successor public key, signed by the successor key.

## P4.4 State machines

Authority object (generic): `issued → active → (expired | revoked)`, both terminal for that object; a re-issue creates a new object with a new id. A cached status entry: `fresh → stale` at max-age; `stale` is unusable for consequential calls.

Break-glass: `requested → granted` (requires two distinct signatures and an expiry) `→ active → expired → review_pending → closed` (requires a review receipt). Any other transition, including reactivation of an expired grant, is rejected.

Kill switch: `inactive → active → re_enabled`; re-enable requires an authorized actor and a receipt; while `active` every scope beneath denies. Unknown state (unreadable switch record) denies.

## P4.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `LC-E001` | status source unavailable | deny write/spend; reads only per policy |
| `LC-E002` | status older than max-age | deny consequential |
| `LC-E003` | status version rollback | reject the list; keep last-good; if none, deny |
| `LC-E004` | signer unavailable, receipt cannot be minted | consequential actions MUST be denied (reads only per explicit policy); an unsigned decision record MAY be queued and signed on recovery, leaving the chain gap evident (P13-R01) |
| `LC-E005` | break-glass expired or unreviewed | deny; closure blocked until review |
| `LC-E006` | kill switch active | deny with receipt naming the switch |
| `LC-E007` | key used outside overlap | reject signature |
| `LC-E008` | break-glass without second signature | refuse grant |

No error maps to allow.

## P4.6 Security considerations

Mitigated: stolen long-lived token (short TTLs), departed employee still authorized (recertification + status), revocation-list privacy (hashed bitmap), compromised revocation key (signed monotonic lists, anchored externally), replay of an old status list (version monotonic), kill-switch abuse (dual control for re-enable, receipts), break-glass insider hole (dual control + post-hoc review).

Not mitigated: a compromised status issuer can revoke at will (availability) or fail to publish (bounded by max-age deny); a compromised clock (bounded by skew, made evident by anchors); a signer outage (consequential actions are denied and an unsigned record is queued for later signing where supported - P13-R01).

## P4.7 Privacy considerations

Revocation lists reveal targets if unhashed: subjects MUST be hashed/opaque. Break-glass justifications are free text and may contain sensitive incident detail: they live in evidence with retention policy, access controlled, and MUST NOT be echoed into public surfaces. Kill-switch actor identities are references.

## P4.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | All objects load with expiry. | An approval without expiry is rejected (a shipped regression class: allow paths silently flipped to BLOCKED under fail-closed expiry checks - LIMITATIONS reviewer fix pass). | A zero-value time is rejected as missing, not treated as epoch. |
| R02 | Revoke mid-session: next call denied with receipt. | A gate that checks status only at session start allows and is caught. | Revocation just after a cached read: denied at the next call inside the bound. |
| R03 | At 20.5 min bound, the cache is cold. | A cache that serves past the bound allows and is caught. | Push unavailable: pull floor still enforces the bound. |
| R04 | Newer version accepted. | A rolled-back version is rejected. | A same-version list with different content is rejected (version monotonic, content pinned). |
| R05 | Verification works inside overlap; fails outside. | A gate that accepts a retired key forever is caught. | Dual-control rotation: concurrent approvers yield exactly one rotation (LIMITATIONS rotation ceremony); offline verification of a past receipt still verifies against the pinned published key after retirement, while an online check with that key outside the overlap fails. |
| R06 | Dual-signed expiring grant with review closes. | Single-signature grant is refused; expired grant is denied. | A grant without review receipt cannot close. |
| R07 | Kill switch denies all scopes beneath. | A switch that only denies the exact agent id (not descendants) is caught. | Kill switch record unreadable ⇒ deny. |
| R08 | Bundle within max-age prints current validity; past it prints `VALID_AT_DECISION_TIME` + age. | A verifier that prints "valid" past max-age is caught. | A bundle whose status is now revoked prints the revocation, never plain valid. |
| R09 | Status down: write denied with receipt. | A status-down path that allows a write is caught. | Read under explicit policy allowed; read cannot escalate to write. |
| R10 | Past recertification window: consequential requires re-approval. | A gate that ignores `recert_due` is caught. | Recertification record with a stale mandate digest is rejected. |
| R11 | Push update shortens the bound. | A push that is unsigned or older-versioned is ignored. | Push revocation followed by pull older list: monotonic check keeps the revocation. |

## P4.9 Conformance profile

`agentid-conformance/P4/v1-core`: P4-R01..R10. `v1-full`: adds R11. A deployment claiming "instant revocation" MUST have passed R02/R03 and MUST publish its declared bound; without them the only permitted wording is "revocation bounded by max-age".

## P4.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P4-R01 | `shipped` | Expiry is structural (point file §9; LIMITATIONS shows expiry checks as fail-closed behavior). |
| P4-R02 | `shipped` | One uniform live-status contract (`statusLookupFromToken`): the signed token is verified once per acceptance (signature, structural expiry, freshness within `max_status_age` + skew, monotonic version) and yields a per-index lookup bound to the token `sub` URI. The MCP gate uses it per call; the lease broker (`LeaseBroker.StatusCheck`) and approval review (`ApprovalWorkflow.StatusCheck`) consult the same chain status before issuing/resolving a lease or approving. A revocation or stale/unavailable status stops the next consequential call with a receipt; a pure read follows the explicit read policy. `compile` attaches a `status_list` reference and a fresh signed status token to compiled artifacts; a hand-built hop without a `status_list` reference has no status to consult. A stale/unusable startup token leaves the gate running but denies status-dependent consequential calls (`AT-E009`) until refreshed by pull or push. |
| P4-R03 | `shipped` | The declared bound is bundle TTL + status max-age + clock skew (`revocationBound`, exposed as `MCPWrapper.RevocationBound`); `RevocationBound()` returns 0 (the unbounded/undeclared sentinel) when no bundle TTL is declared instead of claiming a finite sum. Bundle freshness, live status freshness/expiry and the monotonic status pin are enforced per call; an authenticated HTTP push transport (R11) can shorten the bound, while pull remains the floor, so no cache extends a revocation beyond the declared components. |
| P4-R04 | `shipped` | Every status-token verification path (`verifyStatusToken`: live, stateless and archived) requires a monotonic `version >= 1`. The live MCP consumer additionally pins the accepted version + content digest across refreshes and reloads, rejects version rollback and same-version forks (`LC-E003`), and accepts equal-version identical refreshes. |
| P4-R05 | `shipped` | Rotation ceremony with signed records, overlap expiry, and dual control shipped 2026-12-13 (LIMITATIONS "Rotation ceremony"). KMS custody shipped (AWS/GCP KMS, signer command). Offline verification of historical receipts with caller-pinned keys ships (P14-R05) and is not bounded by the overlap. |
| P4-R06 | `shipped` | Grant lifecycle `requested -> granted -> active -> expired -> review_pending -> closed` (no other transitions, no reactivation); ≥2 distinct signatures over pinned keys (`LC-E008`) bound to the authenticated `Signature.Kid` + key material with distinct identities, structural expiry capped at 24h, a role matching the mandate `break_glass.role`, closure requires a review receipt, expired/unreviewed denies (`LC-E005`), and every load/mutation fails closed on corrupt/unreadable state. Gate consumption is narrow by design: only under a mandate `break_glass` rule (`dual` + `review_required`) does an active scoped grant substitute for the R10 recertification re-approval, and each use records `grant_id/scope/role/expires_at` in the signed receipt obligations; an active grant matching the rule's role is preferred, and an expired/unreviewed/role-mismatched covering grant denies only when no active matching grant exists; it bypasses nothing else. |
| P4-R07 | `shipped` | Signed kill-switch records for `agent:<id>` / `mandate:<digest>` / `fleet` (broker `RevokeSystem` system scope retained); every `tools/call` beneath the scope denies at the next call with an `LC-E006` receipt naming scope/activator/time (signer-down: denial stands, receipt lost per P13-R01(a)); parent agent scope denies descendants; corrupt/unreadable state denies. Re-enable is authority-enabling: it records `re_enabled_by/at` and requires a distinct actor and a distinct pinned key; the loader/compile require `lifecycle_trusted_keys` whenever a lifecycle dir is configured, and a forged carried-key record is rejected. Gating is on the MCP tools/call path. Operator CLI: `agentid lifecycle kill-switch activate|reenable`. |
| P4-R08 | `shipped` | `OfflineStatusReport` + `evidence verify` print per-token `status_age`/`max_age` and label `CURRENT` / `VALID_AT_DECISION_TIME` (past max-age or exp, with age) / `REVOKED` (referenced `(uri, idx)`) / `UNVERIFIABLE` (future `iat` with the true signed age, or a referenced `(uri, idx)` with no bundled token); revocations match by `(uri, idx)`; `evidence verify` prints distinct `REVOKED` / `UNVERIFIABLE` / `VALID_AT_DECISION_TIME` verdicts (exit 3 for any status downgrade, never plain `VERIFIED`). Archived verification is unchanged. |
| P4-R09 | `shipped` | Validator status-unavailable/read policy: revoked status denies reads, unavailable/stale status denies write/spend, and a pure read (stage `read`, read effect when declared, no amount/budget key) may proceed under the exact grant; the MCP `actionFrom` stamps `mapping.Effect` so the effect guard is live on the MCP path (P4-C), covered by `TestStatusUnavailableReadPolicy`, `TestP4StaleStatusStopsNextCall` and `TestP4CUnavailableStatusDeniesExportEffectOnMCPPath`. |
| P4-R10 | `shipped` | Signed recertification records reference mandate digest+version (never mutate the signed mandate) and verify against pinned keys; anchor = max(`mandate_issued_at` — separate from `bundle_issued_at` and preserved when recompiling the same mandate digest into the same output directory — and the newest verified decision); past `recertify_every` write and side_effect calls are `recert_due`-denied with a receipt until the newest decision is `recertified`, an envelope-bound approved `recertification` workflow request, or the R06 allowance satisfies re-approval. A later `rejected` record re-dues; future-dated decisions beyond 30s are rejected/fail closed. Reads are not gated. Operator CLI: `agentid lifecycle recert record`. |
| P4-R11 | `shipped` | Push transport: `StatusPushHandler` and authenticated `POST /status/push` on `NewMCPHandler` and `MCPStreamableHTTPGateway` accept a signed status token (raw body or `{"token": ...}`), apply the same `RefreshStatus` signed/monotonic/bounded contract through `IngestStatusPush`, and return the accepted version/digest (`409` on `LC-E003`, `400` on other refusal). A pushed revocation shortens the bound and a later older pull cannot resurrect it; reload still refuses a status-pin regression (`LC-E003`) and copies the serving pin on success. `IngestStatusPush` remains the programmatic seam. |

## P4.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Push vs pull per deployment. | Control-plane | Roadmap step 7 pilot. |
| 2 | How does the wrapper hot-reload a fetched pack without dropping in-flight decisions? | Gate | HA deployment trial. |
| 3 | Is the kill switch itself revocable with a receipt, and who may activate it (dual control for re-enable)? | Gate/security | Kill-switch design review. |

---
