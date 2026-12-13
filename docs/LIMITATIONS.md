# Limitations (kept current)

**Rule:** update this file every task; nothing claimed closed here without
evidence; user can check anytime. `scripts/check-claims.sh` must stay green.
Rule is **enforced** by `scripts/check-limitations.sh` (+ `check-claims` R8) **+ `scripts/require-limitations-update.sh` + `.githooks/pre-commit`** (staged `docs/LIMITATIONS.md` required every task, ASAP): LIMITATIONS exists, project-wide rule, required discovered honesty retained, no contradictions; current discovery must be logged. Not a per-task `git diff` prover.

## Scope / product
- `agentid-core`: enforcement + evidence, not a CA/issuer, not KMS/HSM, not
  trusted-approver key registry, not SOC2/ISO/FedRAMP, no market validation.
- no analytics/funnel telemetry collected; no published telemetry; optional OTel-compatible evidence output (not a proprietary SDK in core); shadow is trial.

## F1 (consequential-action control) — production scoped, not global
- **`stage=side_effect` needs valid approval only when `RequireApprovalForSideEffect`**;
  forced **on in production `Fleet=="production"`** (no opt-out in production),
  **not** default-on everywhere; non-production + read/plan unaffected.
- no-shadow for S2-01: unapproved consequential blocked even in shadow.
- "stop" = deny-before-downstream on **wrapped, fail-closed production `MCPWrapper`, `Mode=="enforce"`, not unwrapped**;
  **not** a no-incident promise; **S2-01 blocks even in shadow**.
- production rejects `*DevSigner`; `ExternalSigner` ≠ proven KMS/HSM.
- `AllowUnapprovedSideEffect` only non-production explicit; mutually exclusive.

## F2 (approval replay) — narrow durable replay marker, NOT exactly-once
- `nonce` required; **`mcp` generates deterministic action `nonce` when absent** (retry + replay); `nonce` **uniqueness separate `nonce:` key** + `id|nonce`; `approval_request_id` separate.
- `Ledger.ConsumeApproval`: atomic mutex; replay rejected; `nonce` checked
  earlier in `checkApproval`; **nil ledger disables replay**; only consequential branch.
- **optional durable `Ledger.ApprovalStoreDir`: shared-local-FS `O_EXCL`
  `.used` marker + fsync + fail-closed** — **NOT SQLite**, not network, not crash-absolute.
- **separate `DurableApprovalStore`: modernc SQLite `approvals.db`, WAL+FULL
  attempted not readback, `key TEXT PRIMARY KEY`, `INSERT OR IGNORE` atomic,
  sha256 key, fail-closed** — **separate namespace/store**, not the same as `Ledger`.
- `ApprovalWorkflow.Consume` single-use in-memory; `ApprovalWorkflow` requests
  in-memory; optional durable replay marker; **not full workflow persistence**.
- `MarkApprovalUsed` bool; best-effort; use `ConsumeApproval==true`.
- `ConsumeKey=false` loses cause; **fail-closed on consume, not read-only `Used`**.
- **NOT exactly-once downstream; no no-downstream-on-failure ordering complete;
  no reconciliation complete; no crash-with-downstream; no network/crash absolute.**
- approval authenticity **separate** (F4/F5/F13); signed ≠ trusted approver.

## S2-04 signed schema migration
- `Body` adds `issued_at`,`signature_alg`,`system`,`nonce`; `system`/`nonce` populated; `id` full digest `rcp_`+Hash; `httpapi` full; `testdata/vectors` + `demo-anchor*` regen (own mock not external TSA); **`demo-anchor` own-mock NOT real external TSA; NOT external CMS; `resource.system=meta-ads`.**

**CMS:** `VerifyAnchorCMS` `openssl ts -verify` + `-CAfile` + optional `-untrusted`, requires `VerifyAnchor`. **Local TSA + CMS test passes** (own local TSA + generated CMS; no real external TSA; no network); `demo-anchor` own mock + `VerifyAnchor` separate. **Remaining CMS:** provision **real trusted TSA + pinned CA + real RFC3161** + fresh token + rotation + revocation + CI + changed-head regen + external verify; **not claiming real external TSA.** `approval*`,`downstream_status`,`envelope_digest` recompute + `MaxClockSkew` not fully closed; `id` NOT in `Body`. **`VerifyReceiptExternal` checks `signature_alg`. `VerifyChain` requires primary `Signature`. `VerifyEvidenceBundle` rejects missing `id`. Closed (S2-04 remaining): `VerifyChain`+`VerifyHashes` verify `id==rcp_+Hash(Body-without-id)` full digest; `VerifyChain` verify `signature_alg` non-empty + `==signature.alg` (primary; additional dual-sig algs unaffected); `VerifyReceiptExternal` already checks `id`.** Remaining **NOT `VerifyChain` `system`+`nonce` separately + `MaxClockSkew`/`issued_at` time policy + fractional `timeLayout` + `TotalFor` robust time + `envelope_digest` in `Body`/recompute + `approval*`+`downstream_status` extra signing + CMS external TSA trust root (offline/no network; `CMS` chain-of-trust = external openssl + real TSA)**; **NOT full S2-04; NOT exactly-once.** `VerifyReceiptExternal` `receipt_id` no-op diagnostic hardened.

## Receipt / proof — S2-03 partial
- **cannot prove exactly-once; local authorization receipt != downstream success; no atomic cross-system proof.**
- S2-03 `appendDownstreamResult` now **wired** into `mcp.go` downstream paths; **not complete; NOT exactly-once**; receipt-count + concurrency + OTel reconciliation updated + tested; `allowed_pending` + `result`; no atomic cross-system; append/signing error surfaced not silent; `failed`-result recorded only if append succeeds; NOT exactly-once. (no false succeeded first slice; rest open)
- receipt currently proves **authorization**, not **execution**; **`allowed_pending`
  not `succeeded` before downstream** (S2-03 first slice); schema drift after append; `downstream_status`/`executed`/`downstream_ref`/`completed_at` partial; `agentid_mismatch`=no mismatch observed NOT full reconciliation; `agentid_mismatch=true` only explicit; `downstream_ref`=nil unless explicit downstream; `completed_at`=local result-receipt time;
  no full `agentid_mismatch` execution reconciliation closed.
- signed hash chain + offline verify = proof of recorded evidence, not proof
  no unwrapped path; **not** global no-unapproved; not KMS.

## F3 shadow
- shadow = forward-with-verdict trial; denied **non-S2-01** can execute once;
  operational errors blocked; **S2-01 unapproved consequential blocked in shadow**;
  shadow is **not production-safe enforcement**; `Fleet=="production"` + `Mode=="shadow"` not forbidden;
  `Mode=="shadow"` != `Fleet=="production"`. **S2-08 production `mcp` rejects `Mode==shadow`**; no-shadow remains.

## S2-11 durable `Ledger` (SQLite) — partial
- `SQLiteLedger` append-only API + DB triggers block UPDATE/DELETE; not `DROP TRIGGER` (stale `appendDownstreamResult` comments removed)/INSERT-forgery/raw-file resistant; not full tamper-resistant, WAL+FULL attempted not readback, `busy_timeout=5000` + UNIQUE id (`BEGIN IMMEDIATE` + `busy_timeout`; not full `SQLITE_BUSY` proof), commit-before-ack (not unknown-commit), restart `VerifyChain` (not full field coverage); **NOT exactly-once downstream; no atomic cross-system; not full S2-11.**

## Concurrency
- `mcp` serializes `Act` receipt append (`w.mu`); downstream outside lock;
  `ApprovalWorkflow` own mutex; SQLite local atomic; **not exactly-once downstream**.

## Honesty
- "F1 production scoped" + "F2 narrow SQLite replay marker" only; **P0 F1/F2
  not globally closed**; adversarial repeatedly PARTIAL on verification scope,
  not proof. See `docs/reference/claims-register.md`, `scripts/check-claims.sh`.


## Chosen migration
- **`schema_version=2` + full S2-05** (not piecemeal v1); full S2-04 v2 retained; verify v1 separately; append-only history not rewritten. `docs/DECISIONS.md`.

## Hard blockers for full production / full S2-04 (not claimable)
- **Real external TSA + pinned trusted CA + real RFC3161** — local generated CMS proves verifier path only; no real external TSA trust. `CMS SignedData` digest binding `VerifyAnchor` ≠ trusted time.
- **Trusted-time CMS verification `openssl ts -verify` + trust root** — local `-CAfile` + `-untrusted`; needs real CA + TSA cert + trust policy.
- **Trust-root provisioning + key ownership + rotation + revocation + CI + changed-head regen** — needs keys infra; no hardcoded secrets.
- **`envelope_digest` recompute** — needs full original canonical envelope retained + reserved-key policy + schema-v2 + append-only migration + tests.
- **`approval*`,`approval_id`,`approval_digest`,`approver`,`approval_signature`,`approval_request_id`** — needs schema-v2 + S2-05 durable trusted approval + key trust + linkage + replay + tests.
- **`downstream_status`,`downstream_ref`,`executed`,`agentid_mismatch`, downstream reconciliation** — S2-03 result + `agentid_mismatch` partial; needs durable result linkage + no-downstream-on-failure + reconciliation; **NOT exactly-once**.
- **`MaxClockSkew`,`issued_at`** — not checked + `timeLayout` seconds-only + no fractional + `TotalFor` string; needs S2-18 time + migration + tests.
- **`schema_version`,schema-v2** — v1 signed fields can't change silently; needs versioned v1/v2 verifier + regen + append-only history.
- **KMS/HSM + key custody** — `DevSigner` rejected production; `ExternalSigner` not proven KMS/HSM; `RotatingSigner`; production key ownership unresolved.
- PQ pending verdict (2026-12-13): receipt verify returns `verdict` (`valid`/`invalid`/`valid_primary_pq_pending`); a receipt declaring outcome `pending_pq` without an ML-DSA-65 signature is never plain valid (`verified=false`, reason names the PQ leg), `AttachPQLeg` appends the late PQ signature with id/body digest unchanged (verified), and `evidence verify` prints both legs (`pq legs: N complete, M pending`, verdict `VERIFIED_PRIMARY_PQ_PENDING` when pending). The async pipeline shipped 2026-12-13: `pq_async` + `pq_queue_dir` defer the PQ leg on allowed receipts (primary signed synchronously, outcome `pending_pq`, receipt durably enqueued before the gate proceeds; denied receipts still sign synchronously), the wrapper drains in-process after each call when a PQ signer is configured (attestations appended to `<pq_queue_dir>/attached.jsonl`, fsynced), and `agentid pq drain --queue DIR --key SEEDFILE [--kid K] [--out FILE]` recovers after signer-down periods. Error rows are isolated and always re-run; entries are removed only after a clean attach. The sink copy of the receipt keeps the primary-only form (the attestation record binds the late PQ signature to the unchanged receipt id).
- **Multi-sig + PQ full** — `SignatureAlg`, `Signatures`, `DualSign`, `PQSign`, `ML-DSA-65`, key persistence/trust anchor not full; `DefaultPQSigner` ephemeral; no second-language PQ.
- **Go/Python v1 parity** — superseded 2026-12-12: `tools/py-reference` removed (Go-only); see removal bullet below.
- **exactly-once** — can't prove local authorization receipt + downstream + crash + retry + network + atomic cross-system.
- **unwrapped paths + policy correctness** — can't stop/prove what isn't wrapped + fail-closed + correctly configured.
- **`PROGRAM-STATE` reconciliation** — partial done; old checkpoint conflicts recorded not fully cleaned.


## Hard blocker root causes (from current code + adversarial)
- **`approval*`,`approver`,`approver_key`,`approval_id`,`approval_request_id`,`approval_digest`,`approval_signature`,`approver_keys`,`nonce`,`expires_at`,`envelope_digest`,`tool_schema_digest`,`tool_manifest_digest`,`approval.signature`,`approval.approver != actor`, `notes`** — `Receipt` has no `approval`; `approval_request_id` transient + reserved in `envelope`, not retained; generated approval uses `id`,`approves_request_id`,`approver_keys`, no `approval_id`,`approval_request_id`,`approver_key`,`notes`; key verification uses `approval`-embedded `approver_keys`, no external trust.
- **`schema_version=2` + `approval` + `downstream` + `envelope` + `id`,`nonce`,`system`,`approval`,`downstream_status`,`envelope_digest`** — conditional `schema_version` propagation + `Body` no full fields; `id==rcp_+Hash(Body-without-id)` current `Body`; canonicalization + `ReceiptFromMap` + `ToMap` + `EvidenceBundle` + `httpapi` + `VerifyChain` + PQ + `append-only` can’t silently change; original envelope not retained; full `schema_version=2` not implemented.
- **Durable `ApprovalWorkflow` + `approval_id` + `approval_request_id` + key registry + `ApprovalWorkflow`** — in-memory `requests` + separate replay key only; `Request`,`Review`,`Consume`,`Reject`,`List`,`Get` not persisted; no `approval_id`, key pinning; ordering + replay + atomic `approved→used` + downstream ordering + no rollback + no `agentid_mismatch`.
- **`downstream_status` + `agentid_mismatch` + `downstream_ref` + `executed` + `completed_at`** — S2-03 `appendDownstreamResult` + `allowed_pending` + `not_executed` + `failed` + `succeeded`; `mismatch=false` hardcoded; no `unknown`; no `downstream_request/response` + idempotency + reconciliation; append after downstream can lose/cross-system; **NOT exactly-once.**
- **`MaxClockSkew`,`issued_at`,`TotalFor`,time** — signed `issued_at` not checked; seconds-only; no fractional + robust time; no `MaxClockSkew`.
- **CMS external** — in-process `VerifyAnchor` binding + local `VerifyAnchorCMS` only; no real external TSA + pinned CA + `openssl` trust chain + rotation + revocation + CI + regen.
- **KMS/HSM + key trust + PQ + multi-sig** — `ExternalSigner`,`RotatingSigner`; `DefaultPQSigner`, `PQSigner`, `ML-DSA-65`, `DualSign`; no KMS/HSM production; no trusted key registry; no key ownership + rotation + revocation; no second-language verifier shipped.
- **Unwrapped + policy + no incident + production `F1`,`F2`,`S2-11`,`S2-03`,`S2-04`,`S2-23`.** F1 prod `mcp`, F2 narrow replay; `SQLiteLedger` `BEGIN IMMEDIATE` but `VerifyChain` not full; no full S2-04; no exactly-once.

## S2-10
- `callDownstream` requires `https` for non-loopback static `DownstreamURL`; `http` loopback dev; `SafeRedirect`; `CredentialEnv`. NOT KMS.

## S2-12
- `VerifyEvidenceBundleRequireAnchors` + CLI `evidence verify --require-anchors`. NOT full retention + approval + downstream + agentid_mismatch reconciliation.

## S2-13
- `VerifyEvidenceBundleTrustedKeys` + CLI `--keys`. external `SignerKeys`. NOT `Manifest` signed + no self-crafted unless trusted keys + verification + source separate.

## S2-14
- `PQSigner` accepted in `MCPWrapper`. production `Act` rejects `DefaultPQSigner` when `PQSign`. NOT KMS + trusted registry + rotation + revocation.

## S2-16
- `mcp_proxy.list_changed` strict invalidation `pendingLists`. schema + manifest + `appendDownstreamResult`. S2-09 `Connector` no-double `DownstreamURL`+`Connector`. NOT `BEGIN IMMEDIATE`.

## S2-18 partial
- `VerifyChainSkew` `MaxClockSkew`. `TotalFor`. NOT `timeLayout`. no.

## S2-21
- `requestIDKey`. no `DecodeJSON`. `list_changed`. `json`.

## S2-22 partial
- `ApprovalWorkflow` `notes`,`reject`,`ToMap`, `Get`, `Consume`. `Consume`. `approval`. `id`. no.

## S2-09 connector
- proxy no-double `DownstreamURL || Connector`.

## S2-16 schema/manifest
- schema + manifest drift append `not_executed`. S2-16 still partial.

## Strict Claude hook
- malformed + valid non-event + `tool_input`. `schema_version`. S2-04.

## S2-23 re-scope (FAIL recorded)
- Python `tools/py-reference` S2-23 full checks **FAIL**: `test_anchor` `test_fixture_anchor_verifies_offline`, `test_fixture_response_parses_and_binding_matches`, `test_anchor_rejects_head_mismatch`. cause = `tests/fixtures/demo-anchor*` v1 + anchor + `VerifyChain` schema-v2 + separate v1 paths; not full.
- promise restricted honestly; claims checks `check-claims`,`check-limitations`,`require-limitations-update`. page no approval. `PRODUCT`. NOT full.

## S2 E2E
- `docs/reference/s2-e2e-behavior.md`. no full.

## Concrete ordering (partial mitigated)
- `ApprovalWorkflow.ToMap` includes `approval`.
- `approval_request_id` no longer `Consume`d before `Act`.
- `Act` `ConsumeApproval(rk/nk)` only after `checkConsequentialApproval`; MCP `approval_request_id` `SkipReplayConsume`.
- current ordering checks `Act` + `schemaDrift` + `manifestDrift`, then `Consume` `approval_request_id`, `rk`,`nk`. NOT full atomic + rollback + downstream.
- v1 partial + v2 full.


## S2-06 checks (partial)
- `checkTrustedApprover` opt-in `Validate` + production `mcp` `RequireTrustedApprover` + `TrustedApproverKeys`. Adds trusted key presence + unconditional key match + `approver != actor`; approval-embedded `approver_keys` not trusted. NOT full KMS + revocation + `schema_version=2` + policy + `approver_key` + key trust + profile digest.


## S2-07 status
- production `mcp`: `RequireSignedApprovals`,`RequireTrustedProvenance`,`RequireApprovalForSideEffect`. `RequireTrustedApprover`.
- `checkConsequential`. NOT full `allow_legacy_amount_approval`. `checkApproval`. `ExampleProfile`. `schema`. no.


## Full S2 hard blockers
- `schema_version=2`, full `approval`, `approval_request_id`, `approval_id`, `approver`, `approver_key`, `approver_keys`, `approval_digest`, `approval_signature`, `nonce`, `expires_at`, `envelope_digest`, `tool_schema_digest`, `tool_manifest_digest`, `approval.signature`, `approval.approver != actor`, `notes`, `stage`, `system`, `resource`, `action`, `approval_request_id`, key registry.
- Durable trusted `ApprovalWorkflow`; `approval_request_id`; `approval_id`; `Review`,`Consume`,`Reject`,`Get`,`List`; `approved→used`; `Reject`; replay; restart; expiry; immutable copies; no-downstream-on-failure; ordering; no atomic cross-system; **no exactly-once.**
- `downstream`, `downstream_status`, `downstream_ref`, `executed`, `completed_at`, `agentid_mismatch`, `downstream_request`, `downstream_response`, `downstream_request_digest`, `downstream_response_digest`, `downstream_idempotency_key`, reconciliation, `mismatch=true`, proven `mismatch=false`, `unknown`, `not_executed`, `failed`, `succeeded`, result receipt + append + signing error + no-loss + rollback.
- `mcp-serve`, `wrap`, `gateway`, `hook`, `mcp_proxy`, `Connector`, `DownstreamURL`, `callDownstream`, `appendDownstreamResult`, `CredentialEnv`, `Authorization`, `Content-Type`, `SafeRedirect`, `DownstreamMethod`. `hook` `Claude hook allows unrecognized tools; malformed input blocked`. `hook` no unwrapped.
- production trust root; `ExternalSigner`; KMS/HSM; no private key at rest; key ownership; key fingerprint; trusted key; trusted key registry; `approver_key` + `approver_keys` + `kid` + key match; `approver` + `approver_key`; key trust.
- `RotatingSigner`. No `*DevSigner`, incl inside `RotatingSigner`; production rejection conflict `TestDevKeysFailClosedInProduction`. `DefaultPQSigner`. production `PQSigner`. `ML-DSA-65`. `DualSign`. PQ multi-sig. rotation; revocation; `StatusList`; `CheckStatusLive`; `MaxStatusAge`; `Revoked`; backup + recovery + CI trust + cert provisioning.
- `MaxClockSkew`. `issued_at`. `not_before`. `timeLayout`. `created_at`. `completed_at`. `expires_at`. `periodStart`. `period`. `TotalFor`. `VerifyChain`. `VerifyChainSkew`. `VerifyHashes`. `VerifyReceiptExternal`. `MaxClockSkew`. robust time.
- `mode shadow`. shadow trial. shadow not production-safe. shadow per-surface + `appendDownstreamResult`. production `mode shadow` rejected; `AllowUnapprovedSideEffect` rejected; production `RequireApprovalForSideEffect`.
- No incident proof. no `succeeded` unless `executed`. no policy-correctness. no `unwrapped`. no `downstream-status`. no `not_executed` claimed `succeeded`. no `unknown` claimed.
- external trusted TSA. CMS external TSA + pinned CA + trust chain + revocation + key rotation + fixture regeneration + real external anchor. `VerifyAnchor`. `VerifyAnchorCMS`. `VerifyEvidenceBundleRequireAnchors`. `RFC3161`.
- `Python v1 test_anchor`. canonical `tools/py-reference` `test_anchor` FAILED `test_fixture_anchor_verifies_offline`, `test_fixture_response_parses_and_binding_matches`, `test_anchor_rejects_head_mismatch`; broken `receipt[1].prev_hash`, old `demo-anchor` fixture vs v1/v2; not evidence of complete evidence verification.
- `SQLITE_BUSY`. `SQLITE`. `SQLite`. `BEGIN IMMEDIATE`. `COMMIT`. `ROLLBACK`. commit-before-ack. unknown-commit. full ordering. `SQLiteLedger`. `UNIQUE`. `append-only`. `DROP TRIGGER`. `INSERT OR REPLACE`. schema migration. `WAL`. `FULL`. backup. restore.
- Full `S2-01..S2-23`. no hardcoded secrets. no claim certification.

## Public value surfaces (README + Pages hero, 2026-12-08)
- Superseded round-1 headline "every consequential call approved, bound to what ran, and provable offline" is scoped by adjacent copy: only calls routed through the gate are covered; unwrapped paths are out of scope. "Bound to what ran" = envelope + schema digest binding where implemented (S2-01/S2-16 partials), not full schema-v2 + durable approval + key registry. "Provable offline" = portable bundles + offline verifier, not auditor acceptance (unproven with real auditors). Starter answers state binding/revocation/anchoring as partial; the pilot, not the page, proves what is real.
- README "Prove it in 60 seconds" runs the demo bundle path only: a blocked over-cap call, an approved call, offline verify. It proves the mechanism on synthetic fixtures, not production enforcement, downstream execution, or auditor acceptance.
- Value-story wording (2026-12-08 round 2): headline tightened to "bound to the approved envelope" (envelope + schema digest partials, not full approval evidence); "One receipt per decision" states mechanism, not outcome speed; shadow ask discloses S2-01 consequential still blocks in shadow; stats carry one expansion slot (1→N paths) as direction, not delivered scale; thesis window sentence ("12–24 months") is labeled inference, not NIST-derived.
- Value-story wording (2026-12-08 round 3, Sequoia-lens review): H1 is incident-led ("Block the over-cap agent call before it runs. Prove it offline.") — no "every call approved" absolute. Q&A reworded to buyer language; pricing-theater line removed; "9 harnesses" count moved off the stats band into the adapters section. Moat head reframed as direction ("What would make this hard to copy"), not a claim. Jargon grounded ("NO VENDOR CALLS", "TWO SIGNATURE TYPES", computed-not-predicted verdicts).
- Value-story wording (2026-12-08 round 4, founder cold-read ruling): H1 is "Stop the agent action you never approved. Prove everything you did." — plain words, no jargon-first terms, no dangling pronouns. Supersedes round-3 incident H1, which failed its own 30-second test on cold read.
- Hands-on guide `docs/TRY-IT.md`: every command executed during writing with real recorded outputs (receipt ids/timestamps differ per machine). Python-minted delegations verify in Go for this narrow shape only; no broader cross-language guarantees implied. Level-2 echo server is stdlib-only and verified; the npx filesystem-server variant is marked needs-network/unverified-here. Mock downstream, dev keys, closed-port probe, and synthetic fixtures throughout: the guide proves mechanism, not production readiness, auditor acceptance, or KMS/external-TSA integration.
- TRY-IT mint script resolves the repo via cwd with `AGENTID_REPO` override and fails closed with actionable errors for missing `tools/py-reference` vs missing `cryptography` package. Verified all branches; cross-language minting itself remains narrow-shape only (see above).
- Value-story wording (2026-12-09 round 5, v2 core): H1 is "Give agents scoped authority, not your credentials. Deny what exceeds it; prove the rest." The core claim is replacement of ambient standing authority with scoped delegated authority; denial and receipts are the enforcement/proof moments, not a standalone logging product. Credential brokering is scoped to routed MCP/PEP paths; hooks are decision-only for mapped tools. Expiry is structural; status-list revocation remains partial. Current mandate authoring remains fragmented across signed delegation, profile and tool mappings, a single mandate pack is the target, and only routed paths are covered.
- Visible revamp (2026-12-12): README restructured to problem → 60-second proof → 3-command start → hooks comparison; page gains a why-hooks section and a 3-line start block. Presentation only — no new enforceable controls, claims, or coverage implied.
- Transcript-mined memo revamp (2026-12-12): `intent-work/agentid-page-revamp/PRODUCT-MEMO.md` defines the ideal final state (define-once mandate → brokered scoped authority → offline proof); page/README present it explicitly split today-vs-target. Ideal-state items remain unbuilt until the Stage-1 roadmap ships them; no coverage or capability claim added.
- Adversarial-review fix pass (2026-12-12): hero corrected to per-agent mandate (R15/R16); loop section leads README and follows the page hero; `#scenarios`/`#faq` carry TARGET · FINAL STATE labels; evidence denominators restored (Battery n=100 CXOs; Jellyfish ~20M PRs); definitions strip, trust ladder, 10 scenarios, named production agents added; nav links added; mandate-review and audit-standard terms restored only inside honest-context phrasing. No new enforceable controls.
- CI playground gate fix (2026-12-12): impeccable rendered gate was red before the revamp (7 anti-patterns; revamp's new small-print notes raised it to 14). Fixed honestly — micro-labels raised from 11.52px to ≥13.6px, staccato pricing-note fragments rewritten as a sentence, body background reduced to single-axis hairlines. Both impeccable gates now exit 0 locally. The Python oracle anchor job remains red on pre-existing broken `demo-anchor` fixtures (S2-23; needs honest fixture regeneration, unchanged by this fix). (Superseded by the Python-removal bullet below.)
- Legacy-section audit (2026-12-12): `intent-work/agentid-page-revamp/SECTION-AUDIT.md` grades every untouched page section against the ideal-state vision (2 CONTRADICTS leads, 5 PARTIAL, rest aligned/minor). Audit only — page fixes not yet applied; no claims changed.
- Audit fix items 1–3 applied (2026-12-12): adapters heading + setup titles reframed to agent-boundary (TARGET-labeled), `#value` lead rewritten to ambient-authority root cause, `#thesis` demoted below `#proof`, nav Loop-first (desktop + mobile). Remaining fix-order items 4–7 pending; no new capability claimed.
- Start-cards ideal-state rewrite (2026-12-12): `#start` cards 01/03/04/06 rewritten to memo language (authority broker / define mandate once / autonomy handed over / first denial in minutes); 02/05 unchanged. Pinned tests moved accordingly. No capability change.
- Audit fix-order 4–7 applied (2026-12-12): `#moat` rewritten to mandate-packs/harness-surface/portable-evidence (TARGET-labeled; dual-signature demoted to table stakes), `#proof` OTEL verbs scoped to the static demo + benchmark labeled roadmap (superseded by the measured-line bullet below), `#flow` lead corrected to scoped-authority (never carries the secret) with TARGET note around generated steps, `#system` routed-path qualifiers + OTEL removed from bundle-contents claim. No new capability claimed.
- Python removal — Go-only (2026-12-12): `tools/py-reference`, the seven Python framework adapters, their tests, and the Python capture/screenshot/funnel utilities are deleted; CI runs Go tests only (plus playground gates). Cross-language surface: `agentid verify-signed` on Go crosstest artifacts is now the only signature-verification surface; no second-language verifier is shipped and no cross-language parity is claimed. The S2-23 Python anchor failures are closed by removal (Go anchor fixtures/tests unchanged and passing). TRY-IT's Python mint is replaced by the Go `agentid mint-dev` command (dev keys only); framework integrations are documented as plain HTTP calls to `hook-serve` (`docs/reference/http-gate.md`).
- Reviewer fix pass on the Go-only batch (2026-12-12): demo/flow-demo approvals gained `expires_at` (allow paths had silently flipped to BLOCKED under fail-closed expiry checks; captures regenerated, outcome pinned by tests); README/examples aligned to `mint-dev` output with an integration test; `mint-dev` refuses key overwrite without `--force`, enforces `0600` on `signer.pem`, strict `--minutes` 1..1440; reference-doc falsifiers repointed to Go tests; CI scripts run a built `staticserve` binary (double-run proven); `capturesync` fixed-order + `staticserve` loopback validation.
- Audit completion tails (2026-12-12): `#proof` publishes one measured local latency line (Go benchgate harness, hook-serve purchase_ads deny path incl. dev/default receipt signing, 10 warm-ups excluded, n=200, nearest-rank, loopback, AMD Ryzen 3 3250U laptop, 2026-12-12: p50 4.0ms / p95 8.4ms; raw result + rerun commands in `intent-work/agentid-page-revamp/benchmark-2026-12-12/`; not a harness or production-signer benchmark); footer carries the R30 supporting line — absolute wording vs routed-paths-only coverage is accepted debt (scoping stated in hero/#start); stats-band wording aligned. `#flow` 3D simplification deferred (audit low-priority; journey tests pin the stage).
- Ideal-state system design doc (2026-12-12): `docs/architecture/ideal-state-design.md` — Hello-Interview-framework design for reaching the memo's final state (requirements, quantified NFRs, decision-driving capacity math, planes, deep dives, failure matrix, scaling path). Design target only; §9 splits shipped/partial/target per component. No capability claimed.
- Design deepened (2026-12-12): §4.13 intent→enforceable-policy pipeline (sources, representation, deterministic compile, simulation, drift/scheduled mandate review), §4.14 single plug-in architecture (six surfaces, session binding, churn, placement tradeoffs), §4.15 individual-developer quick-setup + Auth0/Supabase-grade DX lessons, §10 exhaustive benefits by persona with delivering mechanism. Still design-only; §9 honesty split updated (developer-setup row). Note: `check-claims.sh` enforces banned-vocabulary rules only — shipped/target labeling in these docs is reviewer-checked, not gate-checked.
- Design-agent pipeline continued (2026-12-12): Amazon deep dive (`companies/02-amazon.md`) + INVARIANTS 18–22 (customer-backwards spec, brevity forcing function, silent-read review, mechanisms over intentions, reversibility classification). Research artifacts only.
- Design-agent pipeline continued (2026-12-12): invariants converted to `design-agent` subagent (~/.config/opencode/agent/design-agent.md; verified in opencode agent list). Earlier `hld` specialist retained.
- Design-agent pipeline continued (2026-12-12): Airbnb deep dive (`companies/10-airbnb.md`) + INVARIANTS 62-66 (EPD fusion, shared language before scale, living components, tool-the-gaps, code-as-medium). Pipeline complete 10/10; agent conversion next. Research artifacts only.
- Design-agent pipeline continued (2026-12-12): Cloudflare deep dive (`companies/09-cloudflare.md`) + INVARIANTS 57-61 (sans-IO separation, minimal assumptive APIs, battle-test-then-open-source, standards-from-deployment, published debugging trails). Research artifacts only.
- Design-agent pipeline continued (2026-12-12): DeepMind deep dive (`companies/08-deepmind.md`) + INVARIANTS 51-56 (goodput over utilization, deterministic replay, single-controller model, reproducibility tiers, scale-changes-failure-math, same-program-every-scale). Research artifacts only.
- Design-agent pipeline continued (2026-12-12): OpenAI deep dive (`companies/07-openai.md`) + INVARIANTS 45-50 (humans-steer-agents-execute, invariants-over-implementations, evals-as-spec, spoiler-controlled backtests, throughput-adjusted gates, knowledge gardening). Research artifacts only.
- Template library (2026-12-13): `agentid template sign|verify|use` produces and consumes signed starter templates (mandate + tools registry). The signature covers schema_version/name/description/mandate/tools (canonical JSON, numbers normalized through json.Number); verification always requires an explicitly trusted signer PEM (no implicit trust), rejects unsigned/tampered/wrong-key templates, and `use` writes mandate.json + tools.json only after verification. Template distribution, a hosted library, and claim-later accounts remain target.
- Benchmark suite (2026-12-13): `benchgate -suite` measures hook-serve deny / approval-band / allow scenarios sequentially, reporting per-scenario p50/p95/mean/max and counting false positives (allow-expectation denials); scenarios are never pooled. The allow scenario needs `TRYIT_DOWNSTREAM_TOKEN` in the hook-serve env and a no-downstream read tool. Single laptop, sequential loopback: no concurrent-load, MCP-surface, approval-HTTP, or production-signer numbers are claimed (artifact: `intent-work/bench-suite-2026-12-13/`).
- Discovery (2026-12-13): `agentid doctor --discover <tools-list.json> --server NAME --out DIR` registers a server's tools from a captured tools/list response and classifies effects from server-declared MCP annotations (readOnlyHint→read; mutating non-destructive→write; unannotated/contradictory/malformed→side_effect, fail-closed; idempotentHint never lowers). Writes tools.json + mandate.draft.json (dry-run). Live tools/list fetching and automatic registration at wrapper startup remain target; annotations are declarations, not proof of behavior.
- Doctor import shapes (2026-12-12; Codex 2026-12-13): `--import-mcp` accepts Claude `.mcp.json` (`mcpServers`), VS Code `.vscode/mcp.json` (`servers`), and Codex `config.toml` (`[mcp_servers.<name>]` tables via a TOML-subset parser: sections, string scalars, string arrays, `.env` subtables; inline tables/dotted names/malformed values, duplicate sections, duplicate keys, duplicate `.env` sections, and env-before-server all error instead of partial-importing). Other client config shapes remain target.
- Doctor import (2026-12-12): `agentid doctor --import <claude-settings.json> --out DIR` finds the agentid hook config and drafts mandate+tools from its delegation (dry-run; approver/deny gaps warned, never auto-enforced). `--import-mcp <client-config>` drafts placeholder tools from `mcpServers` (real tool names must be mapped via tools/list before compiling). Other client config shapes remain target.
- Promotion gates (2026-12-12): `receipts promote` enforces `--min-receipts` and records an optional `--shadow-report` file SHA-256 in the PromotionRecord (missing report refuses). Canary-period automation and dual-signoff widening gates remain target.
- Canary monitor (2026-12-12; rollback 2026-12-13): `receipts monitor` evaluates deny-rate in the promoted mandate's canary window vs pre-promotion baseline (pass 0 / pending 2 / breach 3; chain-verified sink required). With `--rollback-to PREV --out ACTIVE` (both required; ACTIVE distinct from both inputs under canonical abs+symlink+SameFile comparison, so relative/symlink aliasing of the mandate or PREV is refused with exit 2) a breach verdict restores PREV's bytes to ACTIVE atomically (temp+fsync+rename+directory fsync; the existing ACTIVE file's mode is preserved, 0644 default) and exits 3 — restore failure is reported as `rollback: FAILED` on stderr and never changes the breach exit code, and a failed restore leaves any existing ACTIVE file untouched; pass/pending write nothing and the evaluated mandate is never mutated. Scheduling the monitor (cron/CI) remains the operator's.
- verify-tsa CLI (2026-12-13): `agentid verify-tsa --resp RESP.der --cacert ROOT.pem [--head HEX]` verifies RFC 3161 responses in-process (status, optional imprint, messageDigest, CMS signature, signer chain) against pinned roots only — system trust stores are never consulted; Sectigo fixture integration-tested (valid / head-mismatch / tampered cases). TSA provisioning and rotation cadence remain operator policy (`docs/ops/tsa.md` runbook).
- Durable-approval restart flake (2026-12-13): `TestWrapperDurableApprovalAcrossRestart` flaked across second boundaries because its "restart" regenerated the delegation (new `issued_at` → new leaf ID) while approvals correctly bind the delegation ID. Fixed test-side to model a real restart (same config re-read, fresh wrapper/workflow) and pinned the fail-closed behavior: a genuinely re-issued delegation does not honor an old approval and never reaches downstream. No production behavior changed.
- Adversarial-review fixes (2026-12-13): independent review of the burn-down batch `89196eb..ee9a320` returned PARTIAL (1×P1, 5×P2, 2×P3, no P0); all eight fixed TDD-first in follow-up commits (rollback path-alias guard + atomic restore + breach-exit semantics, AWS session tokens, chain composition, unconditional lock validation, Codex duplicate rejection, anchored-sequence block-scalar test pin, usage strings listing `verify-tsa`/`monitor`). Details in the per-fix bullets above.
- Ops docs (2026-12-13): `docs/ops/anchoring.md` (systemd loop + cron one-shot around `anchor --interval` head-dedupe), `docs/ops/otel-collector.md` (collector config example; the gate emits OTLP/JSON spans only — no dashboard shipped), `docs/ops/tsa.md`. Scheduling/backend provisioning remains operator-side.
- Promotion dual-signoff gates (2026-12-12): optional `--co-approver` must differ from `--approver`; `--canary-hours` stamps `canary_until` into the PromotionRecord. Measured breach-triggered rollback restore shipped (see above); scheduled invocation remains operator-side.
- Promotion CLI (2026-12-12): `agentid receipts promote` writes a version-incremented mandate stamped with approver/stage/receipt-evidence from a chain-verified sink (refuses empty/invalid chains, requires named approver). Canary-period and dual-signoff workflow gates remain target.
- Receipts summary CLI (2026-12-12): `agentid receipts summary --sink DIR` tallies per-action outcomes over a chain-verified sink ledger (promotion evidence base, §4.11). Promotion workflow itself remains target.
- Slack interactive approvals (2026-12-12): `approval_slack_buttons` adds Approve/Reject Block Kit buttons; `POST /v1/approvals/slack/interactive` verifies Slack signatures (HMAC + 5m freshness) before mutating workflow state, records the Slack user in notes, and signs via the configured reviewer. Ticket/IdP channel transports remain target.
- Slack approval paging (2026-12-12): `approval_webhook_url` installs a Slack incoming-webhook notifier (summary text only, no action links; best-effort — failure never blocks request creation). Native Slack button flows and ticket/IdP transports remain target.
- HMAC test vet fix (2026-12-12): removed an unused Sprintf placeholder in the HMAC test that failed CI vet on `5759a56`; no behavior change.
- Ticket HMAC transport (2026-12-12): approval endpoints also accept HMAC-signed callbacks (`approval_hmac_secret_env`, timestamp±5m over body) as alternate auth beside bearer. Native Slack-button/ticket/IdP vendor integrations remain target (generic signed webhook shipped).
- Approval channel transport (2026-12-12): `mcp-serve` mounts authenticated approval endpoints (`GET /v1/approvals`, `GET /v1/approvals/{id}`, `POST …/review`); approve requires `approval_reviewer_key` signer (503 without), reject works signerless. Generic webhook receiver only — Slack/ticket-native transports remain target. Approval endpoints are not mounted on hook-serve (503 by token absence there).
- Revocation file refresh (2026-12-12): opt-in `status_file` re-reads the status token on mtime/size change at call time (no restart; malformed/stale refreshes keep the last-good lookup). Initial lookup still seeds from `status_token` when both are set.
- Anchor loop resilience (2026-12-12): `--interval` loop logs transient failures and continues (graceful SIGINT/SIGTERM stop) instead of exiting on first error.
- Scheduled anchoring (2026-12-12): `agentid anchor --interval` loops with head-change dedupe (unchanged heads skip); one-shot CLI unchanged. Cron/systemd scheduling remains operator-side.
- S3 object sink (2026-12-12): `s3://bucket/prefix` evidence URLs sign PUTs with stdlib SigV4 (env credentials/region, `AGENTID_S3_ENDPOINT` override for MinIO/local stores; verified by independent signature recomputation in tests). Native AWS SDK remains out (zero-dependency constraint).
- Object sink (2026-12-12): `evidence_object_url` PUTs one object per receipt (`<url>/<receipt_id>.json`, Bearer token from `evidence_object_token_env`); durable-record semantics mirror the webhook (spool-best-effort / sole-record-fatal). S3-native SDK sinks remain target (zero-dependency constraint).
- SIEM sink (2026-12-13): `evidence_siem_url` POSTs each receipt as a Splunk HEC JSON event (`{"time","sourcetype":"agentid:receipt","source","event"}`) with `Authorization: Splunk <token>` from `evidence_siem_token_env`; durability mirrors webhook/object (spool-best-effort, sole-record-fatal). HEC is the only native format; other SIEM ingestion shapes (Sentinel/Datadog/Elastic agents) remain target via their collector or the generic webhook.
- S3 Object Lock (WORM) headers (2026-12-13): `evidence_object_lock_mode` (GOVERNANCE|COMPLIANCE) + `evidence_object_lock_retain_until` (RFC3339) add signed Object Lock headers to S3 PUTs; the pair is validated at config load whenever either field is set, even without an evidence sink configured. Retention is enforced by the bucket only when Object Lock is enabled on it; `agentid evidence provision-bucket --object-lock` creates such a bucket (S3 CreateBucket with Object Lock enabled at creation, signed; never modifies or deletes an existing bucket, S3 errors surfaced verbatim), but the gate itself only sends headers on receipt PUTs; generic HTTP sinks ignore the headers.
- External TSA verification in-process (2026-12-12): `VerifyTimestampRespCMS` verifies RFC 3161 responses (imprint, messageDigest, CMS signature, optional pinned-root chain with TimeStamping EKU at genTime) in pure Go — no external openssl. The shipped `agentid anchor` bucket flavor remains local-key stamping; TSQ/TSA anchoring via `anchor_ledger` still uses the existing response plumbing. Progress on any future cryptographic primitives is recorded here if it stalls.
- Evidence webhook + anchor CLI (2026-12-12): `evidence_webhook` POSTs receipts after spooling (best-effort with spool, mint-failing without); `agentid anchor --sink --signer --out` appends bucket stamps for the current chain head (verifiable offline via `VerifyBucketStamp`). Scheduled anchoring remains ops cadence, not a daemon.
- Evidence sink (2026-12-12): opt-in `evidence_dir` spools receipts (canonical JSONL, fsynced before in-memory append; sink failure fails the mint). Reload via `LoadLedgerFromSinkDir`. Object/WORM/SIEM sinks remain target.
- Durable approvals wiring (2026-12-12): `approval_dir` config installs a file-backed workflow — requests persist across restart (SQLite store), consumed approvals reject replay cross-restart (integration-tested). Channel integrations (Slack/ticket/IdP) remain target; requests are in-memory unless durable store set.
- Vault provider vet fix (2026-12-12): removed an unused Sprintf in the Vault test that failed CI vet on `6b1d4b9`; no behavior change.
- Vault secret provider (2026-12-12): `broker_secret_source=vault` resolves KVv2 secrets over HTTP (`<addr>/v1/<prefix>/<lowercase env>`, `X-Vault-Token` from env, configurable field). Native cloud KMS SDK providers remain target (command seam covers CLI-based managers).
- AWS/GCP secret providers (2026-12-13): `broker_secret_source=awssecrets` resolves via Secrets Manager GetSecretValue (stdlib SigV4; creds/region from env, SecretId = env name; optional `broker_secret_aws_endpoint` override) STS session tokens (`AWS_SESSION_TOKEN`/`AWS_SECURITY_TOKEN`) are sent as a signed header when present (both for Secrets Manager and for `s3://` evidence-sink PUTs), and `SecretBinary` payloads are base64-decoded and returned as the secret string; and `broker_secret_source=gcpsecrets` via Secret Manager `:access` (OAuth bearer from `GOOGLE_ACCESS_TOKEN`, project from `GOOGLE_CLOUD_PROJECT`, secret id = lowercase env name; optional `broker_secret_gcp_endpoint` override). Native cloud KMS (encrypt/decrypt) SDK providers remain target; these are secret-manager HTTP APIs, not KMS.
- Secret provider ladder (2026-12-12, extended 2026-12-13): broker secrets resolve via env, files (`broker_secret_dir`), external command (`broker_secret_command`, argv-only exec, validated names), Vault KVv2, AWS Secrets Manager, GCP Secret Manager, or chained fallthrough (`broker_secret_source=chain`: env → file → command → vault → awssecrets → gcpsecrets, each extra included only when its config fields are explicitly set; chain with no extras refuses at load). Native cloud KMS SDK providers remain target (zero-dependency constraint; command seam is the integration point).
- OTel emission (2026-12-12): opt-in `otel_endpoint` POSTs one OTLP span per gate decision (async best-effort; failures never affect decisions). Span schema remains DEVELOPMENT status (projection shipped earlier); collector-side dashboards are operator infrastructure.
- Session-lease persistence (2026-12-12): optional `broker_dir` persists lease metadata + system revocations (never secrets; secrets re-resolve via provider after reload). Wrapper session reuse unchanged.
- Session leases (2026-12-12): `session_scoped` tools reuse one broker lease per system (5m TTL, scope-checked per action via `SecretFor`; revoke/expiry reissues). Per-call leases remain the default.
- Broker leases MVP (2026-12-12): opt-in lease broker (`"broker": true`) issues per-call scoped leases (system+action, 1m TTL) resolved via env secret provider; `RevokeSystem` kill-switch fails closed. Vault/KMS providers and session leases remain target.
- Doctor MVP (2026-12-12): `agentid doctor` validates config and reports wiring (tools/stages/downstreams, credential-env presence by name only, strict state, profile predicates, warnings). No network probe, no file writes in report mode; import/dry-run shipped separately (see Doctor import bullets above).
- Mandate signing (2026-12-12): `agentid sign` envelopes a mandate (canonical map + ES256 sig, kid `mandate_signer`); `compile --require-signed --trusted-signer <pub.pem>` verifies kid+signature before bundling (tamper/wrong-key/unsigned rejected in tests). Signing keys are dev-file based today; KMS-backed mandate signing remains target. Bundle digest is unchanged by signing (D6).
- Mandate compiler MVP (2026-12-12): `agentid compile` compiles a JSON mandate + tools registry into a loadable bundle (delegation with action-scoped typed predicates, stock profile, wrapper config, deterministic bundle digest; signer reused across recompiles). Mandate input accepts JSON or the shipped YAML subset parser (block/flow styles, anchors/aliases, literal + folded block scalars (|, |-, >, >- in map and sequence positions, anchored forms included; keep (+) chomping and indentation indicators error), memo spellings normalized; full YAML spec not claimed — unsupported shapes error; comments are stripped even inside literal blocks, and blank lines inside block scalars are dropped by preprocessing). Effects list validated but not yet used for filtering. Deny-listed/out-of-scope tools compile with warnings and deny at runtime.
- Receipted gate denials (2026-12-12): unknown-tool, invalid-arguments, and policy-unavailable MCP failures now mint signed denial receipts (chain-verified, sink-visible) and return their ids; receipt-mint failures inside Act remain unreceipted by necessity (no signed artifact to chain from) and float-value canonicalization failures surface as mint errors.
- Hook mapped-or-deny by default (2026-12-12): unmapped/missing hook tool names deny by default (all hook surfaces incl. shadow); legacy allow restored only via explicit `"allow_unmapped": true` (`strict_unmapped` retained as forcing flag). BREAKING for configs relying on fall-through. Accepted debt: misspelled keys silently ignored by the permissive parser (pre-existing for all fields) — verify effective policy via `agentid doctor`, which reports the unmapped policy.
- Design-agent pipeline second pass (2026-12-12): DeepMind/Airbnb/Cloudflare upgraded to full-text fetched primaries; Stripe API-review/versioning/idempotency detail added from public Stripe posts; INVARIANTS cross-source confirmations recorded (6 patterns confirmed-by-≥2, rest provisional). Research artifacts only.
- Design-agent pipeline continued (2026-12-12): Anthropic deep dive (`companies/06-anthropic.md`) + INVARIANTS 39-44 (production-weighted parity, shape-over-content diffing, inner/outer verification loops, generator-verifier asymmetry, proportional public governance, production-as-verifier). Research artifacts only.
- Design-agent pipeline continued (2026-12-12): Stripe deep dive (`companies/05-stripe.md`) + INVARIANTS 35-38 (writing-as-leverage, surface-review gates, docs-as-product, engineered findability). Research artifacts only.
- Design-agent pipeline continued (2026-12-12): Netflix deep dive (`companies/04-netflix.md`) + INVARIANTS 29-34 (steady-state hypotheses, assume-failure degradation, blast-radius discipline, single-purpose stateless components, context over control, domain-shaped surfaces). Research artifacts only.
- Design-agent pipeline continued (2026-12-12): Meta deep dive (`companies/03-meta.md`) + INVARIANTS 23–28 (experimentation-as-spec, ship≠release gating, measurement integrity, objective-metric decisions, priced testing cost, decision-tooling consolidation). Research artifacts only.
- Design-agent research pipeline started (2026-12-12): `intent-work/design-agent/COMPANIES.md` (10-org list), `companies/01-google.md` (Google deep dive from fetched primary sources), `INVARIANTS.md` v1 (17 invariants, provisional until companies 2–10 mined). Research artifacts only; no product claims.
- Design-agent improvement pass on the HLD (2026-12-12): `design-agent` subagent (CLI-dispatched by orchestrator) audited `ideal-state-design.md` against all 66 invariants + code truth and corrected falsified today-claims (no 15m bundle TTL / startup-loaded config, no downstream idempotency-key forwarding, no-receipt paths scoped, digest includes `issued_at`, Battery/Jellyfish anchors restored); claims gate green pre/post. Its internal adversarial review awaits founder definition-confirmation in that session.
- HLD rewrite to exhaustive real-world format (2026-12-12): `docs/architecture/ideal-state-design.md` restructured per `intent-work/agentid-page-revamp/DESIGN-PRACTICES.md` invariants (context/constraint/customer-experience front section, full functional catalog replacing top-5 framing, quantified NFRs incl. observability+cost, API catalog, §4.16 cost model, §11 decision records). Interview-format truncation removed by design; today/target honesty split preserved. The `hld` subagent (`~/.config/opencode/agent/hld.md`) encodes these invariants for reuse.
