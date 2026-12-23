# Ideal-state implementation tracker

**Status:** in progress, started 2026-12-22.
**Inputs:** `VISION.md` (21 points), `specs/P01…P21` (normative), `00-INDEX.md`.
**Discipline:** one point at a time; TDD (RED test first, then the smallest implementation, then refactor); Ponytail (smallest complete change, reuse the existing code, no speculative abstractions). Each slice is appended here and the affected spec row in `00-INDEX.md` gets its status.

Status values: `not started` · `in progress` · `done` (all MUSTs implemented and tested) · `blocked`.

## Points

| # | Point | Status | Slices | Next slice |
|---|---|---|---|---|
| P1 | The mandate is one signed, readable object | in progress | P1-A…P1-AA | - ; remaining MUSTs: R01 partial (full v1 field set not consumed end to end), R03 partial, R04 partial (no gate-side re-derivation), R05 partial (opaque tool_schema arrays), R06 partial, R07 partial, R08 partial, R09 partial, R10 partial (label committed by the mandate digest, not surfaced by the gate), R11 partial, R14 partial (import path exists; tool mappings are still a direct compile input); R13 SHOULD partial (promotion evidence enforced at the CLI; the shadow report is operator-authored and runtime shadow is not bounded per effect class) |
| P2 | Delegation only narrows, provably | in progress | P2-A…P2-G | - ; remaining MUSTs: R05 partial (remaining: reconciliation runs at store open and by CLI, not continuously; the unresolved gauge refreshes at load/reload; the monthly `sum_max` predicate buckets only receipts reserved under the leaf; a hold with no receipt evidence needs an operator), R11 partial (constraints-level generators only) |
| P3 | Typed predicates and budgets are exact | not started | - | - |
| P4 | Authority has a lifecycle | not started | - | - |
| P5 | Principal, agent and approver are distinct signed roles | not started | - | - |
| P6 | Agent identity is attested, not declared | not started | - | - |
| P7 | Approval is bound, single-use and contextual | not started | - | - |
| P8 | There is exactly one path | not started | - | - |
| P9 | Credentials are brokered just in time | not started | - | - |
| P10 | The envelope is canonical and the executed action is the decided action | not started | - | - |
| P11 | Decision semantics are explicit and explainable | not started | - | - |
| P12 | Concurrency, replay and crashes are safe | not started | - | - |
| P13 | The receipt is the decision record | not started | - | - |
| P14 | Anyone can verify offline, and re-derive the verdict | not started | - | - |
| P15 | Evidence has a lifecycle | not started | - | - |
| P16 | Tools are discovered and classified, not hand-mapped | not started | - | - |
| P17 | Activation reaches a real denied receipt fast | not started | - | - |
| P18 | Operations are bounded and fail closed | not started | - | - |
| P19 | The broker is the most privileged component | not started | - | - |
| P20 | Interoperability is the point | not started | - | - |
| P21 | Claims never exceed proof | not started | - | - |

## Slice log

### P1-A - exact grant tuples (2026-12-22)

- **Spec:** `P1-R03` (compile-time projection of exact `(effect, action, system)` grants; never a Cartesian product).
- **RED:** `TestMandateExactGrantTuplesNeverWiden` and `TestValidateMandateRejectsBadGrants` failed to build (`MandateAllow.Permissions` and `Grant` undefined).
- **GREEN:** `Grant` type and `AllowBlock.Permissions` added to the existing `Mandate` (no parallel type); `validateMandate` rejects unknown grant effects, empty action/system, duplicates, and `systems`/`effects` mixed with `permissions`; `mandateConstraints` matches a tool only on its exact granted pair, so `(read, get, prod-db)` + `(delete, drop, staging)` never yields `(delete, prod-db)`.
- **Tests:** `internal/agentid/mandate_grants_test.go` (positive, negative control, adversarial tuple case).
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean.
- **Not done in this slice:** the full v1 schema and required-field set, strict unknown-field decoding, signing/version chain/provenance/floor/dual-sign/projection/registry pinning/TTL/import, and runtime effect confinement (the effect component is validated at compile; hop permissions remain `(action, system)` pairs per P2).
- **Today label:** P1-R03 stays `partial`; no `LIMITATIONS.md` change is earned yet.

### P1-B - v1 envelope validation and strict decoding (2026-12-22)

- **Spec:** `P1-R01` (versioned schema, required fields, strict unknown fields), `P1-R02` (expiry is a compile error), `P1-R08` (version chain), and the P1 §3 enums (stage ceiling, provenance, session scope, UTC windows, approver registry).
- **RED:** the `TestMandateV1*` tests failed: an incomplete `approver_registry` was accepted, non-UTC / reversed / incomplete windows were accepted, and the v1 required set was unenforced.
- **GREEN:** `Mandate` gained the v1 envelope fields (`schema_version`, `id`, `purpose`, `prev_version_hash`, `stage_ceiling`, `data_classes`, `approver_registry`, `recertify_every`, `evidence_retention`, `provenance`, `unknown_effect_rule`, `break_glass`, `allow.windows`); `validateMandateV1` enforces the required set, enums, registry fields, break-glass review, the version chain (v1 carries no `prev_version_hash`, v>1 requires it) and UTC ordered windows; v1 top-level unknown keys are rejected in both the JSON and YAML paths.
- **Tests:** `internal/agentid/mandate_v1_test.go`: complete mandate, every required field, unknown field and schema version, version chain, enums and refs, windows.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean.
- **Not done in this slice:** nested strict decoding (`allow`, `require_approval`, window objects), the v1 `Clause` shape for `deny`, v1 `caps` and approval shapes, `PrincipalRef`, signing, provenance index, floor, dual-sign, projections, registry pinning, TTL, legacy import. `deny` stays `[]string` and `caps` stays the legacy object: a v1 mandate using object clauses or list caps is rejected (fail closed), never half-parsed.
- **Today label:** P1-R01 remains `partial`; the full v1 field set is not yet consumed by the compiler.

### P1-C - deny clauses (2026-12-22)

- **Spec:** `P1 §3` `Clause` (effect/action/system/predicate, at least one selector, deny-overrides).
- **RED:** `TestDenyListParsesLegacyStringsAndV1Clauses`, `TestDenyClauseNarrowsBySystem` and `TestValidateMandateRejectsUnenforceableDenyClause` failed to build (`Clause` and `DenyList` undefined).
- **GREEN:** `Clause` and `DenyList` replace `[]string` in the one `Mandate` type. Legacy string entries still parse, and action-only clauses marshal back as bare strings so legacy mandate digests and already-signed mandates do not change. A system-scoped deny now denies only that exact pair. `validateMandate` rejects a clause with no action/system selector and a clause carrying a predicate (the compiler cannot enforce it, so it refuses rather than ignores it).
- **Tests:** `internal/agentid/mandate_deny_test.go`; the existing YAML characterisation test was updated to read `Deny[0].Action`.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean.
- **Not done:** the effect component of a clause is not projected at compile (a match denies regardless of effect, which is conservative), and predicates need the runtime gate before they can be accepted.

### P1-D - approval rules (2026-12-22)

- **Spec:** `P1 §3` `ApprovalRule` (`{effect|amount_above|system -> approver_role, dual}`) and `P1-R01`.
- **RED:** `TestApprovalRuleAmountAboveAndSystemScope` and `TestApprovalRuleValidation` failed to build (`AmountAbove` undefined).
- **GREEN:** `MandateApproval` gained `amount_above`; a rule's amount (`above_usd` or `amount_above.value`) compiles to a `cosign_above` predicate whose action list is narrowed to the rule's system, so a zendesk rule cannot widen to stripe. Validation requires a selector, an approver identity and a non-empty `amount_above.value`. The old first-rule-only `break` is gone: every amount-bearing rule compiles.
- **Tests:** `internal/agentid/mandate_approval_test.go`.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean.
- **Not done:** the `effect` selector is not projected at compile (the approval applies to every amount-bearing action in scope, which is conservative), `dual` and `approver_role` are carried but not yet consumed by the approval workflow, and the caps list / `PrincipalRef` / signing / floor remain.

### P1-E - v1 caps list (2026-12-22)

- **Spec:** `P1 §3` `Cap {key, amount, unit}` and the `allow.caps` shape.
- **RED:** `TestCapsList*` failed to build (`Cap` undefined).
- **GREEN:** `MandateCaps` accepts either the legacy object or the v1 list, round-tripping the legacy object byte-identically. Each list entry compiles to a `sum_max` predicate scoped to the tools whose `BudgetKey` matches the cap key, with the amount converted from integer minor units to a decimal string. Validation rejects duplicate keys, negative amounts, a missing unit and mixed shapes; an unknown unit is a compile error rather than a guessed scale (USD/EUR/GBP = 2 decimals today).
- **Tests:** `internal/agentid/mandate_caps_test.go`.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean.
- **Not done:** only 2-decimal currencies are supported (others are refused); `PrincipalRef`, signing, the floor and TTL remain.

### P1-F - nested strict decoding (2026-12-22)

- **Spec:** `P1-R01` strict decoding, extended from top-level fields to the nested v1 objects.
- **RED:** `TestMandateV1StrictRejectsUnknownNestedFields` failed for all six cases (allow, window, approval, registry, unknown_effect_rule, break_glass).
- **GREEN:** `rejectUnknownV1MandateKeys` now rejects unknown keys inside `allow`, `allow.caps` (object and list entries), `allow.windows` entries, `require_approval` entries, `approver_registry`, `unknown_effect_rule` and `break_glass`. Legacy mandates are untouched.
- **Tests:** added to `internal/agentid/mandate_v1_test.go`.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean.
- **Not done:** `principal` is still a free-form map (no `PrincipalRef`), `amount_above` inner keys are not checked, and signing/floor/TTL/registry pinning remain.

### P1-G - v1 mandate compiles end to end (2026-12-22)

- **What ran:** a full v1 mandate (2 exact grants, a `deny` clause, a system-scoped `amount_above` approval, a `caps` list, a registry ref, `stage_ceiling`) compiled through the real CLI: `go run ./cmd/agentid compile --mandate /tmp/v1-e2e/mandate.json --tools /tmp/v1-e2e/tools.json --out /tmp/v1-e2e/out` -> exit 0, `bundle_digest=8b3ba4ea…`.
- **Observed in the compiled delegation:**
  - permissions = exactly `(ad.credit.purchase, meta-ads)` and `(support.ticket.lookup, zendesk)`; the denied `support.export_customers` is absent.
  - predicates = `sum_max` 500.00 key `ads-budget` and `cosign_above` 500.00, both scoped to `ad.credit.purchase` only.
- **Honest edge:** `export_customers` stays registered in `mcp.json` with no permission, so the call is denied at decision time, not hidden.
- **Not a test yet:** this was a one-off CLI run recorded here. Converting it into a Go integration test is part of P1-H.

### P1-H - the v1 compile proof is a test (2026-12-22)

- **What:** `TestV1MandateCompilesExactGrantsEndToEnd` (`internal/agentid/mandate_v1_integration_test.go`) pins the P1-G CLI run: a full v1 mandate compiles, the delegation carries exactly the two granted `(action, system)` pairs, the denied export is absent, and `cosign_above` + `sum_max` are both scoped to `ad.credit.purchase`.
- **TDD note:** this is a characterisation test - the behaviour already existed, so there was no RED. It prevents a regression rather than driving a new behaviour.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean.
- **Remaining P1 tail:** signing/floor, bundle TTL, registry pinning, `PrincipalRef`, provenance index, widening dual-sign, projections, legacy import.

### P1-I - approver registry pinned in the bundle (2026-12-22)

- **Spec:** `P1-R11` (the approver registry reference is pinned by digest in the signed bundle; a registry change without a mandate change is rejected).
- **RED:** the extended `TestV1MandateCompilesExactGrantsEndToEnd` failed: `bundle approver_registry = <nil>`.
- **GREEN:** `bundle.json` carries the mandate's `approver_registry`; a second compile with a different registry digest produces a different `bundle_digest`, which proves the pin travels with the mandate hash.
- **Verification:** `go test ./internal/agentid` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean.
- **Not done:** the gate does not yet compare the registry against a runtime registry source (there is none to compare against); signing, floor, TTL and legacy import remain.

### P1-J - bundle TTL at the gate (2026-12-22)

- **Spec:** `P1-R12` (fail closed when the bundle is unavailable, digest-mismatched, or stale beyond its declared TTL; expose a staleness metric).
- **RED:** `TestBundleExpired` and `TestParseBundleWindow` failed to build (`parseBundleWindow` undefined).
- **GREEN:** `bundle_freshness.go` adds `DefaultBundleTTL` (168h), `bundleExpired` and `parseBundleWindow`. Compile stamps `issued_at` in `bundle.json` and `bundle_issued_at` + `bundle_ttl` in `mcp.json`; the loader rejects an unparseable or non-positive TTL; the gate records `agentid_bundle_age_seconds` and denies a consequential call with a receipt once the TTL passes.
- **Tests:** `bundle_freshness_test.go` (pure table + `TestStaleBundleDeniesBeforeValidation`: a stale bundle denies before validation, a fresh one does not report stale), plus the integration test asserting the stamped config.
- **Flag (product decision):** the 168h default assumes refresh by recompile + restart. Shorten it once a config-reload or control-plane refresh path exists; a long-running gate with no refresh will deny everything after the TTL.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean.
- **Not done:** no reload without restart; the metric has no alert threshold; signing, floor and legacy import remain.

### P1-K - configured mandate floor at the gate (2026-12-22)

- **Spec:** `P1-R06`/`P1-R09` (the gate rejects a bundle below the configured floor; a `(version, digest)` pair, equality only at the same version).
- **RED:** `TestMandateAtOrAboveFloor` failed to build (`mandateAtOrAboveFloor` undefined).
- **GREEN:** `mandate_floor.go` adds the pure floor comparison (higher version passes, same version needs the exact digest, lower version fails, no floor passes). Compile stamps `mandate_version` and `mandate_digest` into `mcp.json`; `LoadMCPWrapper` refuses to load when `mandate_floor_version`/`mandate_floor_digest` are configured and the mandate is below them.
- **Tests:** `mandate_floor_test.go`: the comparison table plus `TestLoadMCPWrapperRejectsBelowFloor` (floor equal to the mandate loads; a mismatched digest refuses).
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean.
- **Not done:** the floor denial is a startup refusal, not a per-call deny with a receipt naming the floor and presented digests (`MD-E005`); signing/dual-sign and legacy import remain.

### P1-L - v1 is the source of truth for compile; fixtures rewritten (2026-12-22)

- **Spec:** `P1-R01` (v1 required, strict decoding) and `P1-R14` (legacy three-artifact config is import-only), per the direction change below.
- **RED:** `TestCompileRejectsLegacyMandateAsImportOnly` failed before the change: a legacy mandate with `allow.systems` and no `schema_version` compiled. After the change the compile error names `schema_version` and says legacy mandates are import-only.
- **GREEN:** `validateMandate` rejects a mandate without `schema_version` first, so `compile`, `sign`, `pack build/verify/apply` and `template sign/use` all refuse legacy mandates. `Mandate.Deny`, `RequireApproval` and `DataClasses` no longer use `omitempty`, so a signed/canonicalized v1 mandate keeps its required empty arrays instead of losing them.
- **Fixtures:** one shared `v1Mandate(overrides)` builder (plus `v1MandateStruct`) in `mandate_v1_test.go`; `compileFixtures` and every test that compiles or validates a mandate now uses it. `allow.systems/effects` became exact `allow.permissions` grants. The pure YAML-subset parser tests are unchanged; the YAML compile tests use a separate v1 fixture.
- **Pack projections:** `pack` now derives granted systems/effects from `allow.permissions` too, and a systems/effects projection narrows the permission list (never writes legacy `systems`/`effects` beside v1 permissions).
- **Promotion:** `receipts promote` stamps `prev_version_hash` from the pre-promotion mandate before incrementing the version, so the promoted v1 mandate keeps a valid version chain (P1-R08).
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` clean on changed files.
- **Not done:** `P1-R14` import itself (legacy drafts from doctor/discovery stay legacy; the tests upgrade them to v1 before compiling), `PrincipalMap` typing (P1-M), dual-sign/projections/provenance index (P1-N/P1-O), and full `prev_version_hash` verification against the predecessor.

### P1-M - typed `PrincipalRef` (2026-12-22)

- **Spec:** `P5 §3` (`PrincipalRef {kind enum(org|human), issuer, subject, claims_digest?}`) and `P1-R01` (`principal PrincipalRef REQUIRED`, never a raw email).
- **RED:** `TestMandateV1PrincipalRef` failed: a valid typed principal was rejected with `mandate: principal.id is required` (the field was still the free-form map).
- **GREEN:** `principal.go` defines `PrincipalRef` and replaces `Mandate.Principal map[string]any`. `validateMandateV1` requires kind `human|org`, issuer and subject, and rejects any raw email in issuer or subject. Strict v1 decoding now also rejects unknown `principal` keys. `PrincipalRef.ToMap()` is the explicit projection into the delegation subject; `principalSubject` reads it back (v1 `subject`, legacy import `id`). `UnmarshalJSON` accepts the legacy `{type,id}` map as IMPORT ONLY (`legacyPrincipalRef`): it carries no issuer, so it can never validate as v1. The doctor import path uses the same conversion explicitly.
- **Tests rewritten (all kept):** `mandate_v1_test.go` (`validV1Mandate` is typed); `compile_test.go` (`compileFixtures`, the budget fixture); `mandate_v1_integration_test.go`; `promote_test.go`; `compile_yaml_test.go` (`TestParseMandateYAMLSubset` now asserts `m.Principal.Subject`, `v1MiniatureYAML` and the JSON twin in `TestCompileYAMLJSONSameDigest` use kind/issuer/subject - the legacy `memoMiniatureYAML` parser test stays legacy on purpose); `canary_monitor_test.go` (`monitorSetup` struct literal); `v1_draft_test.go` (`legacyDraftAsV1` now completes the draft's issuer, the operator step it already models). The raw legacy mandate JSON files in `canary_monitor_test.go` are unchanged: they exercise the import-only decode.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** the OIDC assertion itself is not verified (issuer+subject are carried, not checked against a JWKS: P5-R06 stays `partial`); `claims_digest` is carried without a digest-shape check; `Delegation.Subject` remains an untyped map (the projection is explicit, the delegation type is not); a legacy principal never gains an issuer automatically.

### P1-N - multi-signature mandate envelope + widening dual-sign (2026-12-22)

- **Spec:** `P1-R07` (a widening change needs two distinct signatures, owner + security approver; requester == approver is a compile error; a widening without both must not install) and `P1-R08` (version chaining by `prev_version_hash`).
- **RED:** `TestClassifyMandateWidening` failed to build (`undefined: ClassifyMandateWidening`). `TestWideningRequiresTwoDistinctSignatures` (one signature, unsigned, same signer twice, two distinct, tampered second), `TestNonWideningChangeKeepsSingleSignature`, `TestMandateVersionChainMismatchRejected` and `TestSignedEnvelopeCarriesSignatureList` all failed: `compile: unknown argument "--predecessor"`, and the signed envelope had no `signatures` list yet.
- **GREEN:**
  - `SignedMandateEnvelope` now carries `signatures []MandateSignature` (each `{alg, kid, value, signer_public?}`) instead of one `signature` + `signer_public`. `sign` signs the canonical body once and appends one signature per repeated `--signer`; `kid` is the signer key fingerprint. `verifyMandateEnvelope` derives the body once and verifies every signature over it, returning which trusted key verified each one; a signature that verifies under no trusted key rejects the whole envelope.
  - `compile` gains repeatable `--trusted-signer` and `--predecessor PREV.json`. With a predecessor, compile verifies the chain (`VerifyMandateChain`: same id, version prev+1, `prev_version_hash` = predecessor digest; `MD-E009`) and classifies the change. A widening requires a signed envelope with at least two signatures whose signers are pairwise distinct by kid and by verifying trusted key: one signature or an unsigned widening is `MD-E006`, the same signer twice is `MD-E007`. A non-widening change keeps the single-signature path.
  - The bundle records `widening` + `widening_reasons` when a predecessor was supplied, so the install record shows which signature rule was applied.
- **Widening rule (conservative; incomparable counts as widening):** next's exact grants (and legacy systems/effects) must be a subset of prev's; every prev cap key must remain with the same unit and no larger amount (a new cap key narrows); every next window must sit inside one prev window and removing all windows widens (no prev windows = unbounded, adding one narrows); every prev deny clause and approval rule must still be present exactly (so even a stricter approval rule is conservatively dual-signed); stage ceiling is ordered read < plan < side_effect and must not rise; expiry must not extend; data classes must be a subset; session scope is ordered per_call < session < task and must not lengthen; a change of id, agent_id, environment or principal, or of break_glass, unknown_effect_rule or approver_registry widens; a longer recertify interval or shorter evidence retention widens. Descriptive fields (purpose, provenance), the promotion record and version/prev_version_hash are not compared, and the tools registry is out of scope (documented in `mandate_widen.go`).
- **Tests rewritten (none deleted):** the shared `signMandateFile` helper in `mandate_sign_test.go` became variadic (one `--signer` per signature) because the envelope is now a list; all five existing sign/compile tests are unchanged and pass. No other existing test asserted the singular-signature envelope, so none needed rewriting. New: `mandate_widen_test.go` (classifier table, 36 cases) and `mandate_dual_sign_test.go` (the P1-R07 acceptance suite, chain mismatch, envelope shape).
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** the widening check runs at compile when `--predecessor` is supplied; there is no separate install command and no gate-side re-check. The owner/approver roles are positional (`signatures[0]`, `signatures[1]`) and are not bound to the principal or an approver registry (P5/P7 target). The classifier sees the mandate only, not the tools registry, and overlapping predecessor windows are not unioned (both can only over-report a widening).
- **Today label:** `P1-R07` stays `partial` (compile-side dual-sign shipped; registry-bound approver identities and install-time enforcement remain target). `P1-R08` is now enforced for the `--predecessor` path only.

### P1-O - provenance index and projection lineage (2026-12-22)

- **Spec:** `P1-R04` (every enforced element carries a provenance pointer; an orphan fails compile, `MD-E008`), `P1-R09` (a projection is a subset, carries the mandate digest + provenance index, and the gate checks the digest against the floor), conflict C4.
- **RED:** `TestProvenanceRejectsOrphanedEnforcedElement`, `TestProvenanceRejectsNonExistentMandateClause`, `TestProvenanceRejectsUnattributedPredicate` and `TestCompiledBundleCarriesCompleteProvenance` failed to build (`ProvenanceIndex` undefined). `TestPackProjectionMandateLineage`, `TestPackRequiresMandateProvenanceIndex` and `TestPackApplyRecordsProjectionLineage` failed to build (`MandateVersion`/`MandateDigest`/`ProvenanceIndex` undefined on `PackProjection`). `TestPackProjectionRefusesUngrantedToolPair` failed before the pair fix: an action-only filter selected a tool whose `(action, system)` pair the mandate does not grant.
- **GREEN:**
  - `provenance_index.go`: `ProvenanceIndex` is `artifact JSON pointer -> mandate JSON pointer` (`<artifact>#<RFC 6901 pointer>`, e.g. `delegations.jsonl#/0/constraints/predicates/0 -> /require_approval/0`), with an RFC 6901 resolver. `requiredProvenance` enumerates the enforced elements actually emitted; `checkProvenanceIndex` requires a pointer for each (an orphan is `MD-E008`) and requires every artifact pointer to resolve in its artifact and every mandate pointer to resolve in the canonical mandate.
  - `compile` emits `provenance_index` in `bundle.json` and includes it in the bundle digest. `mandateConstraints` now returns one mandate source per emitted predicate, so a future predicate without a source fails compile instead of shipping orphaned.
  - `pack`: `MandatePack.ProvenanceIndex` is the mandate's lineage (signed); every `PackProjection` carries `mandate_version`, `mandate_digest` and a `provenance_index` that must be a subset of the mandate's with identical values. `Validate` applies the P1-K floor rule (`mandateAtOrAboveFloor`) plus exact version equality (`MD-E010`), and checks pair semantics: a selected tool must be granted as an exact `(action, system)` pair, never action × system. `ApplyMandatePack` re-checks both and records the lineage in `harness.json`.
- **Tests:** new `provenance_index_test.go` and new pack tests. Existing pack tests were rewritten (never deleted) to carry lineage through the `withLineage` helper, because a projection now requires it (P1-R09); the four mandate-constraint test call sites were updated for the new `predicateSources` return value.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** the profile, the tools registry and the lease/lifecycle bundle members are not mandate-derived in this compiler, so they are not indexed (the profile is stock config, the tools list is a registry input, and lease/lifecycle members do not exist yet). No gate consumes `harness.json` yet, so the projection floor is enforced when a pack is built/applied while the deployment floor for the compiled bundle remains `LoadMCPWrapper`'s P1-K check.

### P1-P - unknown-effect runtime gate (2026-12-22)

- **Spec:** `P1-R03` (an effect class unknown to this schema version: a request naming one is denied unless the mandate carries `unknown_effect_rule`; the catch-all routes to `approval_required` but is not a grant, and an approved unknown-class request is still denied for execution until the effect is classified or a newer schema grants it) and `P16-R03` (an unknown effect resolves to approval-required or denial, never allow).
- **RED:** `TestUnknownEffectWithoutRuleDeniesWithReceipt`, `TestUnknownEffectWithRuleRequiresApprovalNotAllow`, `TestApprovedUnknownEffectStillDeniedForExecution`, `TestKnownEffectUnaffectedByUnknownEffectGate` and `TestCompileStampsUnknownEffectRuleIntoRuntimeConfig` failed to build (`ToolMapping` had no `Effect`, `MCPWrapperConfig` had no `UnknownEffectRule`).
- **GREEN:**
  - `ToolMapping.Effect` is the runtime effect classification (the tool/action's effect class). Empty means unclassified, which keeps the legacy behavior; the seven schema classes pass unchanged.
  - `gateUnknownEffect` runs in `HandleRPC` after the mapping/action are built and before `Act`: a class outside the seven is never allowed. Without `unknown_effect_rule` it denies with a signed denial receipt. With the rule it returns `approval required` and opens an approval request with obligation `unknown_effect_class` (digest-bound like the existing approval path). Even with an approved request - workflow or static approval - execution stays denied; the approval is not consumed, so it remains usable once the effect is classified into a known class.
  - The mandate's `unknown_effect_rule` is stamped into `mcp.json` and loaded into `MCPWrapperConfig`, so the decision path consumes the mandate's rule (absent = deny).
- **Tests:** new `internal/agentid/unknown_effect_test.go` (deny + receipt, approval-not-allow, approved-still-denied, known/unclassified unaffected, compile-to-runtime plumbing). No existing test was changed or deleted.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** the effect class is only what the tool mapping declares - discovery/registration does not classify effect classes yet; the approval loop has no path that actually re-classifies the effect (P16), so an approved request cannot become executable through the gate alone; the `deny`/`require_approval` `effect` selectors are still not validated against the seven at compile.
- **Today label:** P1-R03 remains `partial`; P16-R03 stays `shipped` for stage classification only.

### P1-Q - signed bundle verified at the gate (2026-12-23)

- **Spec:** `P1-R06` (the gate rejects an unsigned bundle, a signature that verifies under no trusted key, and a bundle below the configured floor; bundle signatures and `issued_at` are excluded from the bundle digest, which covers the canonical unsigned policy body only - the receipt body digest is a different object and keeps receipt `issued_at`, P13-R03/SC-2).
- **RED:** `TestLoadRejectsUnsignedBundle`, `TestLoadRejectsUntrustedBundleSignature`, `TestLoadRejectsTamperedBundlePolicy` and `TestBundleDigestIgnoresSignaturesAndIssuedAt` failed: the compiled bundle carried no `signatures` and `mcp.json` named no `bundle_trusted_keys`, so an unsigned bundle, a wrong-key signature and a tampered tool/profile/delegation all loaded (`TestSignedBundleLoadsAndServes` failed its signature assertion too). Negative control run after GREEN: with the verification call temporarily disabled the same tests fail; with the digest replaced by a digest of the whole bundle file the digest test fails.
- **GREEN:** `bundle_sign.go` defines `BundlePolicy` - mandate digest, leaf delegation subject/actor/expiry/constraints, profile, tools, provenance index; never signatures or `issued_at` - plus its canonical body and digest. `compile` builds that body from the artifacts it just wrote, digests it and signs it with the configured signer; `bundle.json` records `signatures` and `mcp.json` records `bundle` + `bundle_trusted_keys` (the dev signer's public key, `root.pem`). `LoadMCPWrapper` rebuilds the body from exactly the artifacts it will enforce, refuses an unsigned bundle, a recorded digest that does not match the rebuilt body, and any signature that verifies under no trusted key; the existing P1-K floor check stays in front of it.
- **Tests:** new `internal/agentid/bundle_sign_test.go` (unsigned, wrong trusted key, tampered signature value, missing trust anchor, tampered tool/profile/delegation, positive load-and-serve, digest exclusion proven with a genuine second signature plus an `issued_at` change). No existing test was changed or deleted.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** verification applies when `bundle` is configured - compiled configs always are, but `mint-dev` and hand-written configs still load without a bundle; bundle signing reuses the dev-file signer (KMS/HSM-backed bundle signing is target); the floor refusal is still startup-only, not a receipted per-call deny naming the floor and the presented digests (`MD-E005`); there is no runtime approver-registry source to compare against (`MD-E012`).
- **Today label:** `P1-R06` stays `partial`.

### P1-R - golden-vector determinism (2026-12-23)

- **Spec:** `P1-R05` (the same mandate plus the same registry version set produces the identical bundle digest, independent of map iteration order; a semantically different mandate produces a different digest).
- **RED:** the new `TestP1R05*` tests failed because no fixed reference existed yet (`testdata/p1r05/golden.json` missing). No implementation change was needed: the first compiled digest became the pinned vector.
- **Characterisation test, not new behaviour:** the compiler is already independent of map iteration order because every map that reaches the bundle digest goes through `CanonicalJSON` (sorted keys) - the map-based provenance index included. The golden test pins that against a committed reference instead of a recompile compared with itself.
- **Golden vector:** `internal/agentid/testdata/p1r05/{mandate.json,tools.json,golden.json}` pins `bundle_digest=ba380377…` and `mandate_digest=60b78003…`. Regenerate after an intended change with `UPDATE_GOLDEN=1 go test ./internal/agentid -run TestP1R05`.
- **Tests:** `internal/agentid/p1r05_determinism_test.go`: (a) two compiles agree on the digest, the canonical policy bytes (rebuilt from the artifacts as the gate does, cross-checked against the stored digest) and the bundle bytes minus `issued_at`/`signatures` (excluded by P1-R06); (b) reversed JSON object key order in both input files keeps the digest; (c) a one-digit cap change changes it; plus a direct provenance-index insertion-order test.
- **Mutation control:** with the map-key sort removed from `CanonicalJSON`, the insertion-order test fails (10/10 runs); restored, all pass.
- **Residual (honest):** the tools registry was consumed as an ordered list: reversing the tools array yielded `89ac88…` instead of the golden `ba3803…`. Fixed by P1-R2 below (registry array order) and P1-R3 below (`allowed_args` order).
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Today label:** `P1-R05` stays `partial` (map-order determinism is pinned by golden vectors; registry array order is fixed by P1-R2 and `allowed_args` order by P1-R3; opaque tool_schema arrays and authored mandate lists remain).

### P1-R2 - canonical tools registry (2026-12-23)

- **Spec:** `P1-R05` (the same mandate plus the same registry version set produces the identical bundle digest).
- **Defect:** reversing the tools registry array changed the bundle digest (`89ac88…` vs golden `ba3803…`). The registry slice reached `BundlePolicy.Tools`, `mcp.json`, the first-match tool lookup and the session-lease action list in input order.
- **RED:** `TestP1R05ReversedToolsRegistryKeepsDigest` failed with `89ac88…` vs `ba3803…`; `TestP1R05DuplicateToolNamesRejected` failed because compile accepted two mappings for one tool name.
- **Fix:** `canonicalTools` (`internal/agentid/compile.go`) sorts the registry by name after unmarshal and rejects duplicate names (`tools: duplicate tool name %q`). Duplicates are rejected rather than resolved first-match: one tool name is one mapping, so two mappings for it is ambiguous authority, not an ordered preference. `checkToolMappings` already rejects duplicate names for wrapper configs, so compile now follows the loader's existing rule.
- **Golden vector:** canonical order is sorted order, so the pinned digest moved from `ba3803…` to `83e1bc…` (mandate digest unchanged at `60b78003…`). Regenerated with `UPDATE_GOLDEN=1`: an intended change (the old vector pinned a non-canonical input order), not a regression.
- **Order audit:** permissions are deduped and sorted; predicate action lists are sorted; budget-key stamping is per tool; provenance-index keys are mandate-derived and canonicalised by `CanonicalJSON`. The only first-match lookups (`MCPWrapper.tool`, `HasTool`) are unambiguous once duplicate names are rejected at compile.
- **Residual (honest):** `allowed_args` order inside one mapping still reaches the digest (reversing it yields `de6e41…`), although it is a set at runtime, so `P1-R05` stays `partial`. Fixed by P1-R3 below.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Today label:** `P1-R05` stays `partial` (map order, registry array order and `allowed_args` order are canonical; opaque tool_schema arrays and authored mandate lists remain).

### P1-R3 - canonical allowed_args (2026-12-23)

- **Spec:** `P1-R05` (the same mandate plus the same registry version set produces the identical bundle digest).
- **Defect:** reversing `allowed_args` inside one tool mapping changed the bundle digest (`de6e41…` vs golden `83e1bc…`). `allowed_args` is a set of argument names (the runtime only tests membership), but the slice reached `BundlePolicy.Tools`, `mcp.json`, the downstream argument projection and the session-lease action list in input order.
- **RED:** `TestP1R05ReversedAllowedArgsKeepsDigest` failed with `de6e41…` vs `83e1bc…`; `TestP1R05DuplicateAllowedArgsRejected` failed because compile accepted a repeated argument name.
- **Fix:** `canonicalTools` (`internal/agentid/compile.go`) sorts each mapping's `allowed_args` and rejects duplicates (`tools: tool %q has duplicate allowed_args entry %q`), consistent with duplicate tool names, grants and cap keys. The set of allowed argument names is unchanged; only its spelling is canonical.
- **Golden vector:** sorted order differs from the fixture's authored order, so the pinned digest moved from `83e1bc…` to `e83e05…` (mandate digest unchanged at `60b78003…`). Regenerated with `UPDATE_GOLDEN=1`: an intended change (the old vector pinned a non-canonical order), not a regression.
- **Order audit (recorded, not fixed):** the remaining order-sensitive inputs are (a) arrays inside the opaque `tool_schema` - downstream JSON Schema content where array order can be semantic (`prefixItems`, `oneOf`), so it is committed verbatim rather than guessed; and (b) authored mandate lists (`data_classes`, `allow.permissions`, `deny`, `require_approval`, `caps`, `windows`) - the mandate is the signed document and its digest commits to what the author wrote, so reordering it is a different signed mandate. Every map reaches the digest through `CanonicalJSON`.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Today label:** `P1-R05` stays `partial` (compile-side registry canonicalisation is golden-pinned; opaque tool_schema arrays and authored mandate order remain as recorded).

### P1-S - non-authored drafts cannot propose trust; the label survives signing (2026-12-23)

- **Spec:** `P1-R10` (MD-E011) and its interaction with `P1-R01`; test vector R10 (a generated approver is rejected; relabeling after signing fails) and negative control N4.
- **Terms enforced** (only when `provenance` is not `authored`; `authored` is exempt):
  - *approver identity*: a concrete person/account designated to approve - `require_approval[].approver`, `promoted.approver`, `promoted.co_approver`. Roles (`approver_role`, `break_glass.role`, `unknown_effect_rule.approver_role`) are policy and stay allowed.
  - *credential*: any credential value or credential-bearing reference in any string - URL userinfo, a credential-named query parameter with a value, well-known token prefixes at a word boundary (`sk-`, `ghp_`, `xoxb-`, `AKIA`, …), JWT shape, `Bearer`/`Basic` values, PEM private keys, and `name=value`/`name: value` pairs with credential names.
  - *downstream endpoint*: any `scheme://` URL in any string of the document. The whole canonical mandate is walked, so a future field cannot slip past a hand-maintained list.
  - *trust anchor*: `approver_registry` (any entry), `principal.issuer`, and pinned key material (covered by the credential scan).
- **R01 conflict resolution:** `approver_registry` and `principal.issuer` are required exactly when `provenance == authored`; a non-authored draft must carry neither. Rationale: the registry selects the people whose approval means anything, so a draft that chooses it has proposed trust, and requiring it of drafts would push generators to invent one. A draft stays signable (signing the proposal is the point of the label) but can never be R01-complete: making it enforceable requires a human to add the trust and relabel it `authored`, which changes the signed body and invalidates the draft's signature.
- **RED:** `mandate_provenance_test.go` failed to build (`MandateProvenanceGenerated` undefined). Mutation controls after GREEN: with the R10 call removed, all 6 trust-anchor cases, all 7 credential/endpoint cases, the endpoint-in-grant case and the concrete-approver case were accepted; with `authored` also restricted, the authored positive controls and `TestMandateV1AcceptsCompleteMandate` failed; with the registry requirement restored unconditionally, the trust-free draft failed; with the producer label removed, `TestDoctorDiscoverCLI` failed.
- **GREEN:** `mandate_provenance.go` adds the label constants, `validateDraftProvenance` (called first in `validateMandate`, before the schema gate so the legacy draft shape is covered too) and the canonical-document scanner. `PrincipalRef.validateDraft` relaxes only the issuer requirement; `validateMandateV1` requires the registry only for authored mandates and no longer dereferences a nil registry. Doctor/discovery/import drafts are stamped `provenance: generated` (`writeDiscoveryDrafts`, `cmdDoctorImportMCP`, `cmdDoctorImport`, `WriteHarnessDraft`).
- **Tests:** new `internal/agentid/mandate_provenance_test.go` (trust-free draft valid; authored still needs issuer and registry; trust anchors across generated/imported/incident-derived; credentials and endpoints; endpoint in a grant; concrete approver with an authored control; sign + re-read + relabel-fails-verification). Producer assertions added to `discovery_test.go`, `doctor_import_test.go`, `doctor_mcp_import_test.go`, `doctor_codex_import_test.go` and `harness_import_test.go`. No test was deleted or rewritten.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** the compiled bundle does not surface the label (it is committed by the mandate digest inside the signed bundle policy, not displayed by the gate); the producers still emit legacy drafts that become v1 only through the operator step; a trust-free generated draft can still be signed and compiled (the label travels; the lifecycle's human approval is the remaining barrier); an `imported` mandate carrying source approvers is refused until the P1-R14 import design accounts for R10; the scan is conservative (a harmless URL or token-like word in a draft is refused, never allowed).
- **Today label:** `P1-R10` is `partial` (the compile-side rule and the label binding are shipped; the gate does not surface the label).

### P1-T - trust is its own axis; drafts inherit from the baseline (2026-12-23)

- **Spec:** `P1-R01` (trust fields and `trust_source` required of every v1 mandate; completeness = policy complete + trust accounted for) and `P1-R10` (MD-E011), replacing the P1-S authored-only rule.
- **Founder decision:** P1-S made `approver_registry`/`principal.issuer` required only for `authored` mandates. That conflates policy provenance (how the text was produced) with trust authority (who chose the anchors) and forces provenance laundering - relabeling a draft `authored` to make it installable. No users, so the rule is replaced outright, not kept as an interim.
- **Model:** `provenance` stays truthful forever (adopting a draft does not relabel it). A new required `trust_source` says where the anchors came from: `authored` (a human chose them) or `inherited` (unchanged from the operator's configuration). `approver_registry` and `principal.issuer` are required of every v1 mandate again; shape validation is provenance-independent.
- **RED:** `mandate_provenance_test.go` failed to build (`MandateTrustInherited`, `MandateTrustAuthored`, `TrustBaseline`, `validateMandateTrust` undefined). Mutation controls after GREEN: with the baseline check removed from `validateMandateTrust`, 5 tests failed (mismatched digest/issuer, no baseline, authored+inherited, compile option, CLI flag); with the authored-trust refusal removed, `TestNonAuthoredAuthoredTrustRejected` failed; with the registry requirement restored to the P1-S conditional, `TestEveryV1MandateRequiresTrustFields` failed; with the issuer exempted from only the endpoint rule removed, the positive control of `TestNonAuthoredDraftRejectsCredentialsAndEndpoints` failed.
- **GREEN:**
  - `mandate_provenance.go` adds the trust-axis constants, `TrustBaseline{ApproverRegistryDigest, PrincipalIssuer}` and `checkTrustBaseline`: `inherited` must match the baseline exactly (MD-E011), and with no baseline it is refused (fail closed); `authored` trust is not compared. `validateDraftProvenance` refuses `trust_source: authored` on a non-authored mandate and refuses anchors unless `trust_source: inherited`; the canonical-document scan exempts only `/principal/issuer` from the endpoint rule (an identity-provider reference, not a downstream endpoint) while still refusing credentials inside it.
  - `compile.go`: `Mandate.TrustSource` (strict-decoded), required in `validateMandateV1` together with `approver_registry`, `trust_source` enum checked, and `PrincipalRef.validate()` runs for every provenance (the draft-relaxed `validateDraft` is deleted). `validateMandateTrust(m, baseline)` = `validateMandate` + `checkTrustBaseline`; `CompileMandateWithOptions` calls it with `CompileOptions.TrustBaseline`. `compile --trust-baseline BASELINE.json` supplies it.
- **Validation matrix** (`provenance` x `trust_source` x baseline):
  - `authored` x `authored`: accepted; baseline not consulted.
  - `authored` x `inherited`: accepted only with a matching baseline, refused without one.
  - `generated`/`imported`/`incident-derived` x `inherited`: accepted only with a matching baseline, refused without one or on any mismatch.
  - any non-authored x `authored`: refused (MD-E011).
  - any provenance x no `trust_source`: refused (`trust_source` required).
  - any provenance x missing registry or issuer: refused (R01).
- **Tests rewritten (all kept, none deleted):** `TestGeneratedDraftIsNotRequiredToCarryTrustFields` -> `TestTrustFreeDraftIsNotV1Complete` (R01 now refuses a trust-free draft; R10 alone does not); `TestAuthoredMandateStillRequiresTrustFields` -> `TestEveryV1MandateRequiresTrustFields` (all four provenance labels); `TestNonAuthoredDraftRejectsTrustAnchors` -> `TestNonAuthoredInheritedTrustAccepted`, `TestNonAuthoredInheritedTrustMismatchedBaselineRejected`, `TestNonAuthoredInheritedTrustRequiresBaseline` and `TestNonAuthoredAuthoredTrustRejected`; `TestAuthoredMandateMayCarryTrust` -> `TestAuthoredAuthoredTrustAccepted` (baseline irrelevance added); `TestGeneratedDraftProvenanceSurvivesSigning` extended to the trust source. New: `TestImportedInheritedTrustAccepted`, `TestAuthoredMandateInheritedTrustStillMatchesBaseline`, `TestUnknownTrustSourceRejected`, `TestCompileAppliesTrustBaseline`, `TestCompileTrustBaselineFlag`.
- **Fixtures:** `validV1Mandate` carries `trust_source: authored`; the p1r05 golden mandate, the YAML v1 fixture and its JSON twin carry it too. The pinned golden moved `e83e05…` -> `84e8d1…` (mandate digest `60b78003…` -> `a5c920d1…`): an intended schema change, regenerated with `UPDATE_GOLDEN=1`.
- **Verification:** `go test ./...` passes from a clean run; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** `sign`, `pack` and `template` call `validateMandate` without a baseline, so an inherited draft can be signed but not compiled without one (the baseline flag exists only on `compile`); the gate does not consume or display `trust_source` (it is committed by the mandate digest); the baseline pins the registry digest and issuer, not the registry id/version.

### P1-U - policy validity is not installability; the draft compile mode (2026-12-23)

- **Spec:** `P1-R01` (policy-complete vs installable; trust fields are installability requirements), `P1-R10` (MD-E011 stays for inherited trust and for non-authored + authored trust), and ADR SP-9 in `SPEC-90-CLOSING.md`.
- **Founder decision:** no users, so the P1-T rule ("trust is required of every v1 mandate") is replaced by the two-state model, not kept as an interim rule.
- **Model:** a mandate is POLICY-VALID when its schema, grants, denies, approvals, caps, windows, stage ceiling, provenance and trust-source rules are well formed. It is INSTALLABLE when it is policy-valid and carries `approver_registry`, `principal.issuer` and `trust_source`, with inherited trust exactly matching the operator baseline. Plain `compile` and the gate (`LoadMCPWrapper`) require installable; `compile --draft` accepts a policy-valid mandate.
- **Decision (a draft with full trust):** installability is a property of the trust carried, not of the mode. A `--draft` compile whose trust is complete (authored, or inherited matching the baseline) is marked installable and the gate loads it; `--draft` only relaxes the presence requirement. Pinned by `TestDraftWithInheritedTrustIsInstallable`.
- **Marker:** `installable: false` is written to `mcp.json` and to `bundle.json`, and into the signed `BundlePolicy` body. The body commits only the exception (`installable` is the default state), so installable bundles keep their previous digest. The gate refuses at the config level and again after signature verification, so dropping the config marker is not enough and flipping the bundle marker breaks the digest.
- **RED:** `mandate_draft_test.go`: `compile --draft` was `unknown argument`; a trust-free draft was refused by `validateMandateV1` (`principal.issuer`) and by `sign`; no bundle/config recorded installability.
- **GREEN:** `checkInstallableTrust` (`mandate_provenance.go`) is the installability half of R01; `validateMandateTrust` = policy + installable (the default path); `validateMandateDraft` = policy, plus the baseline check when trust is inherited, reporting installability. `PrincipalRef.validate` keeps only the policy shape (kind, subject, no raw email) - the issuer is a trust anchor. `CompileOptions.Draft`, `compile --draft`, `MCPConfigFile.Installable`, `BundlePolicy.Installable` and `bundleInstallable` carry the state.
- **Tests rewritten (all kept, none deleted):**
  - `TestMandateV1RequiresEveryField` (`mandate_v1_test.go`): the trust fields moved out of the policy-required set into an installability assertion. Reason: R01 now distinguishes the two states.
  - `TestMandateV1PrincipalRef` (`principal_ref_test.go`): "missing issuer" moved from a policy rejection to an installability rejection; the legacy principal map stays policy-rejected (strict v1 decoding). Reason: the issuer is a trust anchor.
  - `TestTrustFreeDraftIsNotV1Complete` -> `TestTrustFreeDraftIsPolicyValidButNotInstallable` (`mandate_provenance_test.go`). Reason: a trust-free draft is policy-valid now, and non-installable instead of v1-incomplete.
  - `TestEveryV1MandateRequiresTrustFields` -> `TestEveryV1MandateRequiresTrustToInstall` (`mandate_provenance_test.go`). Reason: policy accepts every provenance without trust; installability requires it for every provenance.
  - `p1r05PolicyBody` (`p1r05_determinism_test.go`): the reconstruction reads the installable marker exactly as the gate does. Reason: the policy body now commits the marker when false.
- **New tests:** `internal/agentid/mandate_draft_test.go` - (a) trust-free `--draft` compiles and is marked non-installable, (b) the gate refuses it at three layers, (c) plain compile still fails, (d) a trusted draft installs, (e) authored + authored installs, (f) a non-authored draft cannot claim authored trust, (g) a trust-free draft signs, the label survives and it compiles only in draft mode.
- **Verification:** `go test ./...` passes from a clean run; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** the gate consumes only the marker, not the mandate's `trust_source`/`provenance` labels (they remain committed by the mandate digest); `sign` has no baseline flag, so an inherited draft can be signed without one; adoption of a draft is not a workflow - a human supplies trust and recompiles; a draft is an ordinary bundle with a marker, not a distinct artifact type.

### P1-V - legacy three-artifact import (2026-12-23)

- **Spec:** `P1-R14` (the legacy three-artifact configuration is an import input only), `P1-R01` (an imported mandate is policy-valid; trust makes it installable), `P1-R10` (a non-authored draft proposes no trust), `P1-R03` (exact grants), `P1-R11` (registry pin).
- **RED:** `internal/agentid/mandate_import_test.go` failed to build (`LegacyImport`, `LegacyImportOptions` and `ImportLegacyDeployment` undefined).
- **GREEN:**
  - `mandate_import.go`: `ImportLegacyDeployment(dir, LegacyImportOptions)` reads the three conventional files (`mcp.json`, `profile.json`, `delegations.jsonl`; the paths inside mcp.json are ignored so a copied deployment imports identically) and returns `{Mandate, Tools, Report}`. `agentid mandate import --from DIR --out DIR [--trust-baseline FILE]` writes `mandate.json` + `tools.json` and prints the report.
  - Mapping (legacy -> mandate):

    | Legacy | Mandate | Rule |
    |---|---|---|
    | leaf subject (`subject`/`id`) | `principal.subject` | verbatim |
    | leaf subject `type` | `principal.kind` | human/user/person -> human, org/organization/company -> org, else reported + human |
    | leaf `actor.id` | `agent_id` | verbatim |
    | leaf `expires_at` | `expires_at` | verbatim |
    | mcp.json `fleet` | `environment` | verbatim; empty -> `unspecified` (never production) |
    | leaf `constraints.permissions` pairs x tools | `allow.permissions` | one exact grant per pair and distinct effect |
    | tool `effect` | grant `effect` | exact when it is a known class |
    | tool `stage` (no effect) | grant `effect` | plan/read -> read, write -> write, side_effect -> no grant (reported) |
    | `constraints.max_amount`, `max` predicate | `allow.caps.max_amount` | tightest value kept |
    | `constraints.budget`, `sum_max` predicate | `allow.caps[].` | same key and bound at 2-decimal minor units; a period is dropped (all-time sum is narrower) |
    | `requires_human_approval_above`, `cosign_above` | `require_approval[].amount_above` | placeholder role `imported-cosigner`; a cosign action scope becomes its systems' rules (more approvals = narrower) |
    | highest granted tool stage | `stage_ceiling` | plan -> plan, read -> read, write/side_effect -> side_effect |
    | operator baseline | `principal.issuer`, `approver_registry`, `trust_source: inherited` | the only trust source; no baseline = no trust fields |
    | `aud`, revocation status list, unknown constraint key, eq/in/min/window predicate | refused | dropping a restriction would widen authority |
    | profile options, tool fields, wrapper settings | reported `unmappable` | kept in `tools.json` where they have a home there |
  - `TrustBaseline` gained `approver_registry_id`/`approver_registry_version` (descriptive; the digest is still the pin that `checkTrustBaseline` compares).
  - `allow.caps` may carry `max_amount` beside the list (`budgets`) because they are different predicates (`max` vs `sum_max`) that compile side by side; `monthly_spend_usd` stays exclusive with the list. The canonical list pointer is `budgets/<i>` when the object shape carries both.
- **Tests:** `mandate_import_test.go`: imported v1 mandate (exact grants, caps, approvals, ceiling, policy-valid but not installable), no baseline = draft (plain compile refuses, `--draft` compiles, the gate refuses it), baseline = installable (compile with `--trust-baseline`, the gate loads), never-wider (compiled constraints against the legacy leaf, plus the legacy stage bound; negative control: a widened max/sum mapping fails the checker, and a mutation control that scaled the cap by 10 made it fail), unmappable reported, unexpressible authority refused, idempotence (identical mandate bytes and equal bundle digests), CLI flags. No existing test was changed or deleted. Mutation control: the direction check fails when the cap conversion is widened.
- **Verification:** `go test ./...` passes from a clean run; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** tool mappings are still a direct compile input (`--tools`) and `mcp.json` is still editable as a source, so the "artifacts are generated outputs, never sources" half of R14 waits on P16 discovery; `stage_ceiling` is not projected into the delegation (the legacy stage bounds the grants at import, but the compile does not enforce the mandate field); the effect component is validated but not projected (hop permissions stay `(action, system)`); the import writes no runtime `mcp.json` around the new mandate; profile semantics are reported, not carried (the compiled bundle uses the stock profile, and its stage allowlist was applied only to grant derivation).
- **Today label:** `P1-R14` moves from `target` to `partial` (an import path exists; the artifacts remain sources until P16).

### P1-W - R01 field semantics, the R04 coverage ledger and the R05 authored-order ruling (2026-12-23)

- **Spec:** `P1-R01` (typed durations, data classes), `P1-R04` (a provenance pointer for every enforced element; an orphan fails compile), `P1-R05` (a semantically different mandate produces a different digest).
- **RED:** `TestMandateV1Durations` and `TestMandateV1DataClasses` failed: recertify `0s`, `-1h` and `not-a-duration`, a negative/non-duration retention, and duplicate/empty/blank data classes were all accepted. `TestProvenanceRejectsEnforcedElementWithoutPointerOrExemption` and `TestProvenanceExemptsNonMandateDerivedArtifacts` failed to build (`checkProvenance`/`provenanceExemptions` undefined).
- **GREEN:**
  - `validateMandateV1` parses `recertify_every` as a positive Go duration and `evidence_retention` as a non-negative one, and rejects empty (including blank) or duplicate `data_classes` entries; an empty list stays valid. The deployment class registry does not exist, so membership cannot be checked (code comment + LIMITATIONS).
  - The P1-R04 ledger now accounts for everything the compiler emits: `requiredProvenance` enumerates every profile field (except `stage_allowlist`, mandate-derived when emitted), every tool mapping, every approval route, the approver registry, and `lease_policies`/`lifecycle_rules` whenever a bundle emits them. `provenanceExemptions` documents the elements that are enforced but not mandate-derived (the canned `ExampleProfile` fields, the tools registry mappings) with their reason instead of faking a pointer. `checkProvenance` requires exactly one account per enforced element: an element both indexed and exempt, an element with neither, a stale exemption and a reasonless exemption are all errors.
  - The ledger is signed: `bundle.json` carries `provenance_exemptions` and `BundlePolicy` commits it in the body the gate rebuilds, so an exemption cannot be added or removed after signing.
- **Tests:** `mandate_v1_test.go` (`TestMandateV1Durations`, `TestMandateV1DataClasses`); `provenance_index_test.go` (`TestCompiledBundleCarriesCompleteProvenance` extended to assert profile and tool coverage, the two call sites renamed to `checkProvenance`, new `TestProvenanceRejectsEnforcedElementWithoutPointerOrExemption`, `TestProvenanceExemptsNonMandateDerivedArtifacts`, `TestProvenanceExemptionRules`); `p1r05_determinism_test.go` (`p1r05PolicyBody` reads the exemptions as the gate does; new `TestP1R05ReorderedAuthoredListsChangeMandateDigest` over all six authored lists and `TestP1R05ReorderedGrantChangesBundleDigest` proving the mandate digest propagates into the bundle digest).
- **Golden vector:** `84e8d1…` -> `c92b25…` (mandate digest unchanged at `a5c920d1…`): an intended change, the signed policy body now commits the exemption ledger. Regenerated with `UPDATE_GOLDEN=1`.
- **R05 ruling:** authored mandate lists are signed content, so reordering one is a semantically different mandate and MUST produce a different digest - current behavior is correct, not a determinism gap. The residual order-sensitive input is the array inside an opaque `tool_schema`, committed verbatim because JSON Schema array order can be semantic.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** the gate does not independently re-derive the provenance ledger (it verifies the signed body only); lease policies and lifecycle rules are not emitted by this compiler yet; no deployment data-class registry exists.
- **Today label:** `P1-R01` stays `partial`; `P1-R04` stays `partial`; `P1-R05` stays `partial` (only the opaque `tool_schema` residual remains).

### P1-X - version chain and approver-registry pin at the gate (2026-12-23)

- **Spec:** `P1-R08` (versions chain by `prev_version_hash`; a version that does not verify against its predecessor is rejected) and `P1-R11` (the approver registry reference is pinned by digest in the signed bundle; a registry change without a mandate change is rejected).
- **RED:** `TestCheckMandateVersionChain` and `TestApproverRegistryDigest` failed to build (`checkMandateVersionChain`, `approverRegistryDigest`, `loadApproverRegistryFile`, `checkApproverRegistryPin` undefined); the two load-level tests failed for the same missing names.
- **GREEN:**
  - `BundlePolicy` now carries `mandate_version`, `mandate_prev_digest` and the pinned `approver_registry`; compile writes the first two into `bundle.json` (the registry was already there) and all three into the signed body, so the pin and the chain position are signed, not merely copied.
  - `compile` stamps `mandate_prev_digest` into `mcp.json`; `mandate_version`/`mandate_digest` were already there.
  - `mandate_version_chain.go`: `checkMandateVersionChain(version, prev, expectedPrev)` - version 1 carries neither, a later version needs both the signed `prev_version_hash` and the configured `mandate_prev_digest`, and they must be equal (`MD-E009`). The gate holds no predecessor mandate, so the configured digest is what "verifies against its predecessor" means at load.
  - `approver_registry.go`: `loadApproverRegistryFile` validates a runtime registry `{id, version, entries}`; `approverRegistryDigest` is SHA-256 over its canonical JSON (the whole document, so a version or id rotation moves the pin too); `checkApproverRegistryPin` refuses a configured registry whose digest differs from the signed pin (and a configured source with no pin), and does nothing when no source is configured.
  - `LoadMCPWrapper` runs both checks after the bundle signature verifies and before anything is served.
- **Tests:** new `mandate_version_chain_test.go` (the rule table, plus the load wiring: matching chain, missing configured predecessor, mismatched predecessor, v1 with a predecessor) and `approver_registry_test.go` (digest golden over the literal canonical document, malformed registry table, no-pin table, load wiring: match, rotation, absent source, malformed file). Rewritten, not deleted: `p1r05PolicyBody` now reads the three new members exactly as the gate does. The p1r05 golden was regenerated (`84e8d1e5...` -> `a3579aad...`; mandate digest unchanged). Mutation controls: removing either gate check makes its load tests fail.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** the predecessor digest is an operator/compile pin, not derived from the predecessor mandate at the gate (the predecessor file is not present there; the actual chain is verified at compile by `VerifyMandateChain`); the runtime registry is a local file only (no registry fetch or refresh); with no configured source the pin is carried but not compared; the config's `mandate_version` is not cross-checked against the signed one.
- **Today label:** `P1-R08`/`P1-R11` stay `partial`.

### P1-Y - R07 gate re-check and R09 deployed lineage (2026-12-23)

- **Spec:** `P1-R07` (a widening change needs two distinct signatures; a widening without both MUST NOT install) and `P1-R09` (a projection carries the mandate digest + provenance index, and the gate checks the embedded digest against its floor).
- **RED:** `bundle_widening_gate_test.go` failed with `compile: unknown argument "--bundle-signer"`; `deployment_lineage_test.go` failed to build (`equalProvenanceValues`, `checkLineagePresent`, `checkLineageAgainstBundle` undefined).
- **GREEN:**
  - `BundlePolicy.Widening` is the compile-time verdict, committed in the signed policy body only when true (like `installable`, so non-widening bundles keep their digest). `bundle.json` keeps an outer `widening: true` copy because the gate rebuilds the body from artifacts; removing or flipping it breaks the digest.
  - At load, `verifyBundleSignature` matches every signature to a trusted key and, when the signed verdict is widening, requires at least two signatures pairwise distinct by `kid` and by matched trusted key (`MD-E006`/`MD-E007`). The delta is never re-derived: the predecessor mandate is not present at the gate.
  - `compile --bundle-signer KEY.pem` (repeatable, `CompileOptions.BundleSigners`) signs the bundle policy with each key; the public keys are written beside the bundle as `bundle_signer_<kid>.pem` and become `bundle_trusted_keys`. A widening compile refuses fewer than two distinct signers before writing (`MD-E006`/`MD-E007`); without the flag the dev compile signer remains the single bundle signer.
  - `mcp.json` now records `provenance_index` beside the existing `mandate_version`/`mandate_digest`. With a signed bundle, `LoadMCPWrapper` requires the lineage (`checkLineagePresent`), refuses a lineage that is not exactly the signed one (`MD-E010`), and applies the floor to the signed mandate (`MD-E005`) in `checkLineageAgainstBundle`.
- **Tests:** new `bundle_widening_gate_test.go` (signed verdict + two distinct signatures load; one signature refused; the same key twice refused; compile refuses one or duplicate bundle signers) and `deployment_lineage_test.go` (mcp.json lineage equals the signed bundle; missing/stale lineage refused at load; presence and staleness/floor tables). Rewritten, never deleted: `mandate_dual_sign_test.go`'s success case now supplies the two mandate signers as bundle signers and reads the verdict from the signed policy; `TestNonWideningChangeKeepsSingleSignature` loads the bundle and asserts the signed policy carries no widening (the outer bool is now exception-only); `p1r05_determinism_test.go`'s `p1r05PolicyBody` reads the widening marker exactly as the gate does.
- **Mutation controls:** disabling the gate widening check makes both refusals load; disabling the lineage presence check turns a missing mandate digest into a bundle digest mismatch instead of a lineage refusal.
- **Not done:** the bundle signers are not bound to the mandate owner/approver identities or an approver registry (roles stay positional); lineage is required only when a signed bundle is configured, so legacy no-bundle configs keep the old path; the gate reads `mcp.json`, not the pack-written `harness.json`; the floor refusal is still startup-only (MD-E005 receipt target).
- **Today label:** `P1-R07`/`P1-R09` stay `partial`.
### P1-Z - promotion evidence and the irreversible shadow bound (2026-12-23)

- **Spec:** `P1-R13` (a mandate change produces an artifact diff plus a shadow verdict delta over a receipt window before promotion, the promotion record references both, and shadow on irreversible effect classes is forbidden), `P8-R06` + conflict `C1` (spend, delete, deploy, privilege, export are never shadowed), `P17-R04` (shadow then enforce).
- **RED:** `promote_test.go` failed to build: `PromotionRecord` had no `ShadowReceipts`/`ShadowWindowFrom`/`ShadowWindowTo`. Once those existed, `TestPromoteBlocksUnelapsedCanary` failed (`mandate: unknown field "promoted" in v1 mandate` - a promoted mandate could not be read back), `TestPromotedV1MandateStaysReadableByMonitor` failed the same way, and every refusal test failed because a promotion with no shadow evidence was accepted.
- **GREEN:** `promote.go` defines the evidence document and the rules; `cmdReceiptsPromote` and `cmdReceiptsSimulate` (`cli.go`) call them.
  - **Report:** `--shadow-report` is required. The file is strict JSON (unknown fields rejected, trailing data rejected): `schema_version: 1`; `stage` one of read|plan|side_effect; `window {from, to}` in the receipt timestamp layout with `from < to` and `to <= now` (an open window has no delta yet); positive `receipts`; non-empty `artifact_diff`; non-negative `verdict_delta {matched, would_deny, would_allow}`.
  - **Receipt count:** the report's `receipts` must equal the chain-verified sink receipts issued inside `[from, to]`; the PromotionRecord stores that count, the window, and the report SHA-256 (`shadow_receipts`, `shadow_window_from`, `shadow_window_to`, `shadow_report_sha256`).
  - **Stage support:** the report stage must be at or above the mandate's `stage_ceiling` (read < plan < side_effect); a mandate with no declared ceiling requires side_effect evidence (fail closed).
  - **Irreversible classes:** any granted class in {spend, delete, deploy, privilege, export} (v1 exact grants and legacy `allow.effects`) refuses both `receipts promote` and `receipts simulate` - the shadow step - with the class named.
  - **Canary honesty:** a `promoted` record on the mandate being promoted is read; an unparseable `canary_until`/`promoted_at`, a window not after `promoted_at`, or a window that has not elapsed blocks the promotion. `promoted` is now an accepted v1 top-level key (operator metadata, not mandate authority) so a promoted mandate stays readable by `receipts monitor` and the next promotion.
- **Tests rewritten (all kept, none deleted):** `promote_test.go` - `TestPromoteWritesVersionedMandateThatCompiles` and `TestPromoteDualSignoffAndCanary` now carry a shadow report (it is required) and assert the shadow receipt count; `TestPromoteGatesMinReceiptsAndShadowReport` is superseded in part: the plain-text report section is gone (a report is now a strict JSON document) and the test asserts the min-receipts gate, a missing report file, and the missing `--shadow-report` refusal; `TestPromoteRequiresApproverAndValidChain` carries a report in its tampered-chain half. New: `TestPromoteAcceptsMatchingShadowEvidence`, `TestPromoteRefusesInvalidShadowReport` (11 cases), `TestPromoteRefusesIrreversibleEffectClasses` (all five classes), `TestSimulateRefusesIrreversibleEffectClasses`, `TestPromoteBlocksUnelapsedCanary`, `TestPromotedV1MandateStaysReadableByMonitor`. `simulate_test.go`: `simulateSink` rewrites its purchase grant from spend to write because the shadow step is now refused for spend; the refusal keeps its own test.
- **Mutation controls:** disabling the irreversible refusal, the count equality, the stage-support check or the canary block each turns its tests RED; restored, all pass.
- **Verification:** `go test ./...` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** the shadow report is operator-authored - `receipts simulate` prints its delta but does not emit the report - and `artifact_diff`/`verdict_delta` are shape-checked, not recomputed; the irreversible bound is enforced on the CLI shadow/promotion path only, not by the runtime shadow mode per tool effect class (P8-R06 stays design there); the canary check reads the promotion record on the input mandate, and scheduling the monitor remains the operator's.
- **Today label:** `P1-R13` moves from `target` to `partial` (the evidence gate and the irreversible bound are enforced and tested; the report is not machine-produced and the runtime shadow bound remains design).

### P1-AA - hot reload of the configuration and its bundle artifacts (2026-12-23)

- **Spec:** `P1-R12` (fail closed when the bundle is unavailable, digest-mismatched or stale beyond its declared TTL; within TTL decide on the last-good signed bundle; expose a staleness metric) - the refresh half. Closes the P1-J flag ("shorten the TTL once a reload path exists" becomes a product choice, not a blocker).
- **Trigger:** `MCPWrapper.Reload()` / `ReloadFrom(path)` plus SIGHUP in `mcp-serve` and `gateway`. No SIGHUP handler existed (`anchor` owns SIGINT/SIGTERM only); `watchReloadSignal` is the trigger loop and is tested by feeding its channel.
- **Path rule:** `ReloadFrom` refuses any path but the one loaded (cleaned compare). The configuration path is an authority anchor; blue/green is an atomic replacement of the file (or of a symlink target) at the same path, never a silent re-point of a running gate.
- **Gates:** the reload reuses `LoadMCPWrapper`, so it runs exactly the startup gates: config parse, signer/custody setup, installable marker, bundle signature against `bundle_trusted_keys` (digest, trust, widening dual-sign, draft refusal), mandate floor, lineage presence, version chain, approver-registry pin, lineage against the signed bundle. On top, a reload refuses a bundle already past its TTL (`bundleExpired`): installing a bundle that can only deny defeats the refresh.
- **Swap:** `reloadMu sync.RWMutex`. `HandleRPC`, the proxy's `ProcessClient`, the hook's `Decide` and the approval handlers hold the read side for their whole unit and call the unlocked `handleRPC` (a recursive read lock can deadlock behind a waiting writer); a reload takes the write side only for the swap, after validation, so in-flight calls finish entirely on the old configuration and later calls see the new one. `reloadSeq` serializes reloads so an older load never overwrites a newer one.
- **Process state carried over:** receipt ledger (the chain continues), metric surface, runtime-attached policy provider, auth token, sessions, HTTP client, broker, approval workflow. A reload that would change evidence sinks, the approval workflow dir or the broker dir is refused explicitly instead of half-applied.
- **Metrics:** `agentid_config_reloads_total{result="success"|"failure"}` beside `agentid_bundle_age_seconds`; `NewMCPWrapper` now always installs a metric surface.
- **RED:** `reload_test.go` failed to build (`Reload`, `ReloadFrom`, `watchReloadSignal` undefined).
- **Tests:** `TestReloadPicksUpValidatedConfig` (the new deny is enforced after reload; the receipt chain continues), `TestReloadRefusesInvalidConfiguration` (bad signature, below floor, stale lineage, missing registry pin, expired TTL, process-owned resource change - each also asserts the old config still serves and the failure metric increments), `TestReloadKeepsTheConfigurationPath`, `TestConcurrentCallsSeeOneConfigurationDuringReload` (A allows, B removes the tool and denies the action: a torn chain/tools pair would deny by policy, which neither whole configuration produces; both outcomes must be observed), `TestReloadMetrics`, `TestWatchReloadSignal`.
- **Mutation controls:** disabling the TTL gate, the path check or the resource check turns its case RED. A deliberately two-phase swap makes the concurrency test fail 3/3 with `torn configuration: "blocked: action/system not permitted by delegation"`.
- **Verification:** `go test ./...` passes; `go test -race ./internal/agentid` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** SIGHUP is wired only in `mcp-serve` and `gateway` (stdio/proxy commands keep startup config); `mcp-serve` mounts no `/metrics` endpoint, so the reload and staleness metrics are scrapeable only where that route exists (the gateway serves it); the reload waits for every in-flight call, so a hung downstream delays it; the 168h TTL default is unchanged; a reload does not re-register auto-discovered tools (the next `tools/list` does).
- **Today label:** `P1-R12` moves from `partial` to `done` for the gate path (load, reload, per-call stale deny with receipt, staleness + reload metrics); the metric-exposure caveat is recorded in `LIMITATIONS.md`.

### P2-A - one attenuation lattice, every R03 dimension (2026-12-23)

- **Spec:** `P2-R01` (one lattice meet, the only constructor of child constraints), `P2-R02` (exact `(action, system)` pairs), `P2-R03` (per-dimension rules), `P2-R04` (unknown dimension aborts), `P2-R07`/`P2-R10` (malformed, unit mismatch, overflow = indeterminate = block), `P2-R11` (property tests + mutation harness).
- **RED:** the new attenuation tests failed to build (`Constraints`, `Attenuate`, `ApprovalObligation`, `predicateAttenuation` undefined). The issuance-path cases for obligations, data classes and expiry were assertion-RED against the old ad-hoc check (it ignored all three), and the depth-cap case was RED too (creation had no cap).
- **GREEN:**
  - `attenuation.go` defines the typed lattice view `Constraints` (permissions, predicates, obligations, data classes, audience, stage, plus the hop dimensions expiry and depth), `ApprovalObligation`, `ParseConstraints`, the classified `AttenuationError` (`attenuation_violation` | `unknown_dimension` | `indeterminate`), and `Attenuate(parent, child)`. The meet returns the child only when it is equal or narrower on every dimension; a widening is AT-E001, an unregistered kind is `unknown_dimension`, and a malformed bound, unit mismatch or checked-int64 overflow is AT-E005 indeterminate.
  - The per-kind rule table `predicateAttenuation` is keyed by canonical kind. Predicate matching requires the same kind and path, a child action scope that covers the parent's, and a rule pass; a child that drops a parent predicate is refused (unbounded is not narrower).
  - `Atom.Unit` carries an explicit predicate unit; numeric bounds compare as exact int64 minor units with checked scaling (no float).
  - `CreateDelegation` is the only issuance constructor and now routes through `Attenuate` (including expiry and depth), `Validate` re-verifies adjacent hops through it (mapping indeterminate to the `indeterminate` outcome), and `AttenuationViolation` is a string facade over the same function. The old `looser` helper is deleted: there is no second attenuation path.
- **Tests:** new `attenuation_test.go` (pair semantics incl. the R02 vector, the full rule table, predicate carrying and scope, obligations/data classes/expiry/depth/aud/stage, unknown/alias kinds, registry completeness, indeterminate classification, exact int64 boundary, document parsing, issuance path and depth cap) and `attenuation_property_test.go` (deterministic generator registry per kind, independent big.Rat oracle, positive narrowing property, mutation harness against a separate-list attenuator, uncovered-dimension report). One existing helper rewritten, none deleted: `constraintWidenings` in `mandate_import_test.go` now calls the per-kind lattice rule instead of the deleted `looser`.
- **Mutation harness:** `TestMutationHarnessCatchesSeparateListAttenuator` passes on `Attenuate` and fails on `separateListAttenuate`, caught on pair semantics (logged example: `permissions: (read, dev) is not a parent pair`).
- **Verification:** `go test ./... -count=1` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** P2-R05 (hierarchical atomic budget reservation), P2-R06 (per-hop revocation of descendants), P2-R08 (cycle rejection; depth is capped but the parent graph is not walked), P2-R09 is exercised only through `Validate` on chains that issuance itself produced (no re-signed widened hop fixture), and P2-R11's generator covers constraints rather than whole mandates. Effect confinement stays with predicates/stage ceiling (a hop names no effect).

### P2-B - per-hop liveness, parent-graph cycles, re-signed widening (2026-12-23)

- **Spec:** `P2-R06` (a revoked or expired intermediate hop invalidates the descendant chain at the next consequential call; status checked per hop), `P2-R08` (a cycle in the parent graph is rejected at issuance; the depth cap is a second bound, rejected at issuance and denied at use), `P2-R09` (the gate re-verifies attenuation at use; a chain that verifies signatures but exceeds an ancestor constraint is denied).
- **RED:** new `chain_guard_test.go` failed to build (`ChainErr*` codes, `chainGraphProblems` undefined). Mutation control for the behavioural claims: forcing the liveness loop back to a leaf-only gate turns `TestMiddleHopRevocationDeniesLeafWithReceipt` RED ("a gate that checks only the leaf status allowed a revoked middle hop") and `TestExpiredIntermediateHopDenies` RED (it reported `AT-E001` attenuation instead of the expired hop, and allowed the hop with no expiry).
- **GREEN:**
  - `chain_guard.go` defines the P2.5 taxonomy as constants (`AT-E001`..`AT-E009`) and `chainGraphProblems(chain)`: duplicate hop IDs, a hop naming itself, a hop whose parent is not the preceding hop (classified `AT-E003` when the named parent is inside the chain - reconvergence - and `AT-E002` when it is absent), then a white/grey/black walk over parent pointers. The walk settles every node once, so malformed input cannot loop.
  - `Validate` checks the parent graph before signatures, bounds depth by the presented length and by each hop's `ChainDepth` (`AT-E008`), checks expiry, `Revoked` and the status list on **every** hop (`AT-E007`, `AT-E006`, `AT-E009`; unavailable status always denies), and only then re-runs the pairwise lattice (`AT-E001`/`AT-E005`). The leaf-only expiry/status block is deleted; the attestation check stays leaf-scoped. Over-budget denials now carry `AT-E004`.
  - `CreateDelegation` walks the parent graph (`Ancestors` + `Parent`) before signing and refuses a cycle (`AT-E003`); `attenuateDepth` names `AT-E008` in its detail.
- **Tests:** `TestMiddleHopRevocationDeniesLeafWithReceipt` (receipt carries `AT-E006` for hop 2), `TestExpiredIntermediateHopDenies` (past and missing expiry), `TestStatusUnavailableDenies` (no lookup, lookup error, stale token past `max_status_age`; a cached token inside max-age still validates), `TestChainGraphProblems` (healthy, truncated, self-parent, three-hop cycle, duplicate, missing/empty parent - the cycle cases returning proves termination), `TestCreateDelegationRejectsParentGraphCycle` (self-parent and reconverging DAG), `TestParentGraphCycleDeniedAtUse` (re-signed cycle), `TestDepthCapIsASecondBoundAtUse` (over-long chain and a short chain whose hop claims a depth past the cap), `TestReSignedWidenedHopDeniedAtUse` (re-signed untouched and narrowed hops validate; re-signed widened hop is `AT-E001`; unit mismatch is `AT-E005` indeterminate), `TestChainDenialCodesAreReachable` (`AT-E004` on the over-budget denial).
- **Taxonomy reachability:** every code in the P2.5 table is now produced by an executed test - `AT-E001`/`AT-E005` (widened and mismatched re-signed hop), `AT-E002`/`AT-E003` (graph tests), `AT-E004` (over-budget; the reservation race is still P2-R05), `AT-E006`/`AT-E007`/`AT-E009` (per-hop liveness), `AT-E008` (depth at issuance and use). The P2.4 state machine needed no correction: all five states are reachable.
- **Verification:** `go test ./... -count=1` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** hierarchical atomic budget reservation (P2-R05) and the budget-race half of `AT-E004`; the built-in MCP status lookup serves one status token and ignores each hop's status-list URI, so per-hop lists need a URI-aware `StatusLookup`; no status list is fetched over the network; `Ancestors` is supplied by the caller (no reconciling store in this repo yet).

### P2-C - hierarchical budget reservation (2026-12-23)

- **Spec:** `P2-R05` (consuming a child budget reserves atomically on every ancestor key in one transaction; total consumption under any subtree never exceeds the ancestor cap), the P2.3 `BudgetRef`/`BudgetCap`, the P2.4 reservation state machine (`reserved -> committed | released`; an elapsed TTL returns to available and never silently commits) and `AT-E004`/`AT-E005`.
- **RED:** `budget_store_test.go` and `budget_gate_test.go` failed to build (`BudgetStore`, `BudgetError`, `BudgetCap`, `BudgetRef`, `OpenBudgetStore` undefined; `MCPWrapperConfig` had no `BudgetStore`).
- **GREEN:**
  - `budget_store.go`: a SQLite store (WAL + FULL attempted, one connection per transaction, `BEGIN IMMEDIATE` with bounded busy retry - the receipt ledger's pattern). `Reserve(key, amount, digest)` walks every ancestor prefix of the path (`org`, `org/team`, …), refuses with `AT-E004` when any capped ancestor cannot fund the amount, and inserts the reservation plus one path row per ancestor in the same transaction; a failure charges nothing. A path with no cap is refused rather than silently unbounded. Tokens are single-use and digest-bound: `Commit`/`Release` refuse a wrong digest, a token not in `reserved`, and an elapsed TTL (which marks it released).
  - `budget_gate.go`: `RegisterChainCaps` merges every hop's `constraints.budgets` (strictest cap wins; a unit conflict is refused); `reserveActionBudget` converts the action amount to exact int64 minor units (no float, overflow checked - P2-R10) and reads the path's unit from the caps. `mcp.go` reserves before the connector/static downstream effect, commits after success and releases after failure or a missing credential. A lost reservation is a hard block with `AT-E004` in every mode, like S2-01: a budget race must not overspend because the mode is shadow.
  - `mcp.json` gains `budget_store_dir`; `LoadMCPWrapper` opens the store, `NewMCPWrapper` registers the chain's caps, and a reload keeps the running store handle (a changed directory is refused) while registering the new chain's caps.
- **Tests:** new `budget_store_test.go`: multi-ancestor charge with no partial charge after a refusal, one ancestor at cap blocks the whole reservation, 24 parallel reserve+commit calls admit exactly 10 against a 1000 cap with no deadlock, TTL returns to available and can never commit, single-use transitions, envelope-digest binding (a refused commit changes no balance), the $2,000 root + $2,000 per hop case admits exactly one $2,000 reservation (not $6,000), an uncapped reservation is refused, key/cap validation, and durability across reopen. New `budget_gate_test.go`: a second $2,000 call at an ancestor cap is denied with `AT-E004` and never reaches the downstream; a downstream failure releases and the retry commits; an uncapped spend is denied when the store is configured.
- **Mutation control:** replacing `BEGIN IMMEDIATE` with a deferred `BEGIN` makes the parallel test fail (5/5 runs, `SQLITE_BUSY` on the lock upgrade); restored, green.
- **Verification:** `go test ./... -count=1` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** the compiler does not emit P2 `budgets` from a mandate's caps, so a compiled chain carries none and its caps remain post-hoc `sum_max` predicates (two separate accounting systems); caps are additive across reloads (a cap removed from the chain is never removed from the store); a downstream that succeeds after the reservation TTL returns an error after the fact and its spend is not counted.
- **Today label:** P2-R05 stays `partial` - the reservation path is implemented and wired, but compiled deployments still consume caps only through `sum_max`.

### P2-D - compiled budgets: the mandate's caps reach the reservation store (2026-12-23)

- **Spec:** `P2-R05` (the compiled half: a chain the compiler produced carries hierarchical caps and the gate's store enforces them), the P2.3 `BudgetRef`/`BudgetCap`, and P1 §3 `allow.caps` (`{key, amount, unit}` list, legacy `max_amount`/`monthly_spend_usd`).
- **RED:** `mandate_budget_test.go` failed before the change:
  - `TestCompiledDelegationCarriesBudgetRefs`: `budgets = [], want [{budget-agent/max_amount 50000 USD} {org/team 250000 USD}]`.
  - `TestLegacyMonthlyCapCompilesIntoHierarchicalPath`: `budgets = [], want [{legacy-agent/max_amount/monthly_spend_usd 100000 USD}]`.
  - `TestCompileRefusesBudgetUnitConflict`: all three cases "compile accepted the conflicting budgets".
  - `TestCompiledAncestorCapDeniesNextReservation`: the first $2,000 call was already denied - `AT-E004: no cap covers budget key "org/team/agent/session"` - because the compiled chain carried no caps.
  - `TestCompiledThreeHopBudgetCannotSpendSixThousand`: `three $2,000 calls won 0 reservations, want exactly 1`.
- **GREEN:**
  - `mandateConstraints` compiles the mandate's caps into the delegation's `constraints.budgets` (P2 §3): a v1 list entry becomes `{key, cap:{amount, unit}}` one-to-one (key as authored, amount already minor units); `max_amount` and `monthly_spend_usd` are converted to exact minor units (`minorUnitsOf`, no float) and synthesized into a fixed namespace rooted at the agent id:
    - `<agent_id>/max_amount`
    - `<agent_id>/max_amount/monthly_spend_usd`
    - `<agent_id>/max_amount/monthly_spend_usd/session` (the reservation leaf)
    Every segment is always present in the leaf so the path does not move when one legacy field is added or removed; a cap exists at a segment only when its field does. Opaque: the agent id is the only identity, no personal data (P2 §7).
  - A spending tool with no budget key of its own reserves through that leaf when a legacy cap exists, so every synthesized cap is an ancestor of its path. The monthly `sum_max` predicate uses the same leaf as its key, so the receipt ledger and the reservation ledger agree on one key instead of two spellings.
  - `mergedMandateBudgets` folds entries per key (strictest amount wins, the source pointer follows the winning clause) and refuses a key declared with two units, or two caps on one path with different units (`AT-E005` territory), at compile. `max_amount` without a currency is refused rather than guessed.
  - Provenance: budgets are enforced elements, so `requiredProvenance` requires one pointer per emitted BudgetRef and `buildProvenance` attributes each to `/allow/caps/max_amount`, `/allow/caps/monthly_spend_usd` or `/allow/caps[/budgets]/<i>` (P1-R04). `MandatePack.mandateLineage` carries the budget sources too.
- **Predicate decision (kept, explicitly):** the `max`/`sum_max` predicates stay. They are the only cap enforcement when no budget store is configured (`budget_store_dir` is optional), `max` is the only per-call bound (the store is cumulative), and `sum_max` is windowed over the receipt ledger while the store is all-time over reservations. When both run, the **store reservation is the authoritative pre-execution bound for hierarchical spend** (atomic across processes, charged at every ancestor); the **predicates are an independent pre-execution policy check** (defense in depth, and the sole bound without a store). They can only disagree by over-denying, never widening: the predicate sees committed receipts, the store sees reserved + committed.
- **Tests:** new `internal/agentid/mandate_budget_test.go` - the two compile-shape tests, the unit-conflict table (same key, one path, missing unit), and two end-to-end tests that compile a mandate, patch only the operator setting `budget_store_dir` into `mcp.json`, load it through `LoadMCPWrapper`, and call until the ancestor cap denies with `AT-E004` (the $2,000 three-level case wins exactly one reservation). Rewritten, never deleted: `TestCompileBudgetPredicateCompiledAndEnforced` (now expects the compiled leaf instead of the bare agent id - the reservation key moved into the hierarchical namespace), and `TestProvenanceAttributesCapListAndEveryApproval` now asserts the budget pointer; the four `mandateConstraints` call sites in `mandate_approval_test.go`, `mandate_deny_test.go`, `mandate_grants_test.go`, `mandate_caps_test.go` and `provenance_index_test.go` take the new budget-source return value.
- **Golden vector:** `18fbf4ff…` -> `039bb8dd…` (mandate digest unchanged `a5c920d1…`): the p1r05 fixture's two list caps now also compile to BudgetRefs inside the signed policy body. Intended, regenerated with `UPDATE_GOLDEN=1`.
- **Verification:** `go test ./... -count=1` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files; the new tests pass under `-race`.
- **Not done:** `budgets` is not an attenuation dimension (the lattice does not compare BudgetRefs; registration's strictest-wins per key is what stops a wider child cap from taking effect, and a child cap on a new key only narrows); caps are additive across reloads; a successful downstream that outlives the reservation TTL is not counted; a tool with an explicit budget key outside the synthesized path is not bound by the store caps, and the monthly `sum_max` is keyed to the leaf so it counts only receipts reserved under it; the `max_amount` reservation is cumulative (at least as strict as the per-call max, never wider) so it can over-deny.
- **Today label:** `P2-R05` stays `partial` - the compiler now emits BudgetRefs and the gate enforces them end to end; the remaining gaps are the TTL-after-success undercount, additive caps and the unattenuated `budgets` dimension.

### P2-F - a possible spend never returns to available (2026-12-24)

- **Spec:** `P2-R05`, and the P2.4 reservation state machine, extended to `reserved -> in_flight -> committed | released` plus `unresolved`: the TTL may return only a hold that never went in flight to available, and never silently commits.
- **The hole:** a process that died after the downstream effect but before `Commit` left a `reserved` row. The TTL elapsed, the budget returned to available, and the real spend was uncounted - repeating it could exceed the cap. (Builds on P2-E, HEAD f5867f8, the heartbeat slice.)
- **RED:** `budget_inflight_test.go` failed to build (`BudgetStateInFlight`, `MarkInFlight`, `ReconcileFromEvidence`, `ResolveReservation`, `BudgetReservationStatus` … undefined). Mutation control after GREEN: counting in-flight rows only while unexpired makes both crash tests fail.
- **GREEN:**
  - **Write-ahead.** The gate calls `MarkInFlight` after `Reserve` and before the downstream call (a hold that cannot be marked is a hard block with a receipt). `in_flight` is durable, counted by `consumedAt` regardless of age, never TTL-reclaimed, and still heartbeated by `Extend`; `Commit`/`Release` settle it however late. Only `reserved` rows that never went in flight are reclaimed.
  - **Reconciliation.** `ReconcileFromEvidence` decides every abandoned (heartbeat-stale) in-flight row in one transaction: succeeded receipt => committed, failed/not_executed => released, no evidence => `unresolved` (still charged). It runs at store open - `NewMCPWrapper` from the in-memory ledger, `LoadMCPWrapper` from the on-disk receipt sink before serving - and `agentid_budget_unresolved` exposes the count.
  - **Operator resolution.** `agentid budget status --store DIR` lists every row. `agentid budget reconcile --store DIR --token ID --outcome committed|released --evidence REF [--operator WHO] [--reason TEXT]` resolves an in-flight or unresolved row only with an evidence reference and records who/why. Double resolution fails; a released row can never be committed.
  - **Schema.** `PRAGMA user_version` 2 migrates an existing store in place (rows copied, never dropped): the reservation rows are durable budget consumption, so discarding them would reset every cap.
- **Evidence matching:** a receipt's `decision.envelope_digest` is the reservation's envelope digest. A succeeded result wins over an earlier failure (a retry of the same envelope), failed/not_executed releases only when nothing succeeded, and an inconclusive receipt (blocked, allowed_pending) is no evidence.
- **Tests:** new `internal/agentid/budget_inflight_test.go`: in-flight past TTL stays charged and still commits; crash-after-effect persists across reopen and reconciles to unresolved; the evidence table (succeeded/failed/not_executed/none); operator resolution requires evidence and records who/why, double resolution fails, released cannot commit; status listing; pre-in_flight schema migration; receipt evidence precedence; sink-evidence reconcile; the downstream observes `in_flight` (write-ahead); open-time reconcile from the wrapper ledger; the unresolved gauge; the CLI. No test was deleted or rewritten.
- **Verification:** `go test ./... -count=1` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** reconciliation runs at open and by CLI, not continuously, so a hold abandoned while the gate keeps running waits for the next open or an operator; the gauge is refreshed at load/reload, not per call; caps stay additive across reloads; a failed receipt that the gate never got to write leaves the hold unresolved (conservative, over-charged) until an operator supplies evidence.
- **Today label:** `P2-R05` stays `partial` - the crash-after-effect hole is closed, but caps are additive across reloads.

### P2-G - caps follow the chain; the spend root covers every budget key (2026-12-24)

- **Spec:** `P2-R05`, the P2.3 path-structured `BudgetRef`, and the P1 floor (`P1-R06`, checked before the budget store is opened).
- **RED:** new `budget_chain_caps_test.go` failed at "a cap removed by the newer chain still applies: capped=true"; new `budget_reload_test.go` failed at "the removed agent cap still applies after reload" and "a refused reload changed the caps: available = -20000, want 20000"; `mandate_budget_test.go` failed at "compile accepted an explicit tool budget key outside the agent namespace" and "available root-agent: key has no cap".
- **GREEN:**
  - **Caps follow the chain.** `RegisterChainCaps` now reconciles in one `BEGIN IMMEDIATE` transaction: every `budget_cap` row is retired (`active = 0`), then the current chain's BudgetRefs are upserted active. Cap readers (`Reserve`, `Available`, `PathUnit`) only see active caps. Reservation rows and path rows are never touched, so a retired key's consumption history is retained; restoring the key makes `consumedAt` sum the history spent in the meantime (no laundering by remove-and-restore). An empty chain retires everything and the next reservation is refused as unbounded (fail closed).
  - **Refused reloads change nothing.** A candidate load already reconciles the shared store with the candidate chain, so `ReloadFrom` now re-registers the serving chain's caps (and closes the candidate's store handle) on every refusal after a successful load, joining a restore failure into the returned error.
  - **The spend root covers every usable key.** The legacy money caps register at `<agent_id>` itself (`legacySpendRoot`), merged strictest-wins by the existing `mergedMandateBudgets` fold (the provenance source follows the winning clause); the unkeyed reservation leaf is `<agent_id>/session`. `mandateConstraints` refuses any granted tool whose explicit `budget_key` is not under `<agent_id>/` with a named error, so an explicit key can never escape the agent-level cap.
- **Schema:** `budget_cap` gains `active` (`user_version` 2 -> 3). A v2 store is altered in place (`ALTER TABLE ... ADD COLUMN active ... DEFAULT 1`) and its rows are kept; a v1 store still runs the P2-F reservation migration first. Existing caps become active until the next chain registration reconciles them.
- **Mutation controls (each restored afterwards):** with the retire `UPDATE` disabled, both chain tests fail; with `AND active = 1` removed from the `Reserve` cap lookup, both chain tests fail (the retired ancestor still blocks); with the namespace check disabled, the outside-key test fails; with `legacySpendRoot` reverted to `<agent_id>/max_amount`, the root-coverage test fails.
- **Tests rewritten (all kept, none deleted):**
  - `TestCompiledDelegationCarriesBudgetRefs` - the max cap is at `budget-agent`, not `budget-agent/max_amount`.
  - `TestLegacyMonthlyCapCompilesIntoHierarchicalPath` - cap at `legacy-agent`, leaf `legacy-agent/session`.
  - `TestCompileRefusesBudgetUnitConflict` - `max_amount`+`monthly_spend_usd` now share the root, so that case reads "declared with units"; the path-mixing case moved to a list cap below the root; the same-key case uses a list cap at the root.
  - `TestCompiledAncestorCapDeniesNextReservation`, `TestCompiledThreeHopBudgetCannotSpendSixThousand` - budget keys moved under the agent id (`cap-agent/...`, `hop-agent/...`), because an explicit key outside `<agent_id>/` is now refused.
  - `TestCompileBudgetPredicateCompiledAndEnforced` - tool budget key `spender/session`.
  - `TestCapsListCompilesToBudgetPredicate` - cap and tool keys `a/...`.
  - `TestProvenanceAttributesCapListAndEveryApproval` - cap and tool keys `support-agent/k1`.
  - `TestV1MandateCompilesExactGrantsEndToEnd` - cap and tool keys `support-refund-agent/ads-budget`.
  - Import fixtures (`legacyToolsFixture`, `legacyLeafFixture`, the caps assertion) - `support-agent/ads-budget`, the imported agent id.
  - `testdata/p1r05` mandate/tools - `golden-agent/ads-budget`, `golden-agent/billing-budget`.
- **Golden vector:** `11d91523…` bundle / `dc80eb40…` mandate (was `039bb8dd…` / `a5c920d1…`): intended, the fixture's cap keys changed; regenerated with `UPDATE_GOLDEN=1`.
- **Verification:** `go test ./... -count=1` passes; `go vet ./internal/agentid` clean; `gofmt -l` empty on changed files.
- **Not done:** reconciliation still runs at open/by CLI, not continuously; the unresolved gauge is refreshed at load/reload, not per call; the monthly `sum_max` predicate is keyed to the leaf, so receipts from an explicit tool key are covered by the store root but not by that predicate; a hold with no receipt evidence still needs an operator; `RegisterChainCaps` reconciles the whole store, so a store directory shared by two deployments would have them retire each other's caps (one store per deployment is the assumed topology).
- **Today label:** the two named P2-R05 residuals are closed (the agent cap now bounds every usable key, and a removed cap no longer blocks). P2-R05 stays `partial` only for the operational items above; the P2 point stays `in progress` (R11 is still partial).


## Direction change (2026-12-22): no back-compatibility constraint

Founder decision: the product is still in development with no users, so legacy tests and legacy code may change. The goal is the exhaustive implementation of the first-principles design, not preservation of the legacy three-file shapes.

Consequence for the P1 tail, in order:
1. **P1-L (done 2026-12-22):** `agentid-mandate/v1` is the source of truth for compile; a mandate without `schema_version` is rejected as import-only (P1-R14). Shared test fixtures were rewritten as v1 mandates (helper first, then the fixtures).
2. **P1-M (done 2026-12-22):** `PrincipalRef` as a typed field (P5 §3), replacing the free-form principal map.
3. **P1-N:** multi-signature mandate envelope + widening dual-sign (P1-R07).
4. **P1-O (done 2026-12-22):** per-harness projections and the provenance index (P1-R04/R09). The P1 point stays `in progress` until the remaining MUSTs (listed in the P1 row) are implemented and tested.

Rule for these slices: a failing test first, the smallest complete implementation, and the full Go suite green before each commit. Breaking a legacy test is allowed only when the spec says the legacy behaviour is superseded, and the test is rewritten to the v1 behaviour, never deleted to hide a regression.

**Merge note (2026-12-22):** P1-W (R01/R04/R05) and P1-X (R08/R11 at the gate) were developed in parallel worktrees and merged. Both changed the signed bundle policy, so the golden vector was regenerated once more after integration: `18fbf4ff…` (the digests quoted inside the two entries above are their pre-merge branch values, kept as history).
