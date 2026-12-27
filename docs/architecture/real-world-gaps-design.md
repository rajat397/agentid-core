# Real-world usability gaps — design for R1–R10

*Status: design only (2026-12-27). No capability is claimed shipped by this
doc. Sources: `docs/REAL-WORLD-GAPS.md` (vision source, R1–R10 + I1–I10),
`docs/LIMITATIONS.md` (workflow persistence, classification, pack/template,
control-plane client), `docs/ideal-state/DEFERRED.md` (D-04..D-06, D-13,
D-16..D-19), `docs/PROGRAM-STATE.md` options 8 (taint) and 9 (stewardship).
Code pointers were read at HEAD `1c155ec`; line numbers are those read.*

**Degree of constraint (inherited, not chosen here).** Go-only single
binary; gate = `MCPWrapper` (`internal/agentid`); core has no network push
listener (push is a seam, `IngestStatusPush`); framework SDKs were removed
2026-12-12 and that removal is recorded, not revisited silently; the
control-plane *service* side is the commercial operator layer by design.
Everything below reuses shipped primitives and designs only the missing
loops named in the task scope.

## Customer experience first (I1 — by role, not "the user")

| Role | Calendar moment | Task in their words | R-items |
|---|---|---|---|
| Policy owner | Weekly tool/schema change lands | "My mandate is stale; draft the delta, I sign it" | R1, R4, R9 |
| Approver / deputy | On-call, approver absent | "Show me the queue; page the deputy if I don't answer" | R3, R9 |
| Integrator (non-author) | First adoption day | "From my existing harness configs, reach a first correct denial" | R4, R5 |
| On-call operator | 03:00 incident | "Kill switch / break-glass, by the clock, from docs alone" | R9 |
| Auditor | Quarterly review | "Verify receipts with a tool that is not this binary" | R8, R10 |
| Platform owner | Deployment review | "Two replicas, kill one, nothing lost or double-spent" | R6, R7 |

Goals: each role completes their task without hand-editing mandate JSON
as the default path, without the author present, and with the safe path
faster than the bypass (I6). Non-goals (plausible, consciously rejected):
a hosted control-plane service (operator layer, see LIMITATIONS
control-plane client bullet); a second gate implementation; manufacturing
pilot evidence in-repo (R10 is format/checker only); ambient data-flow
tracking inside tool arguments (the MCP boundary sees opaque JSON —
see R2 rejected alternative).

**NFRs — quantified or TBD-with-owner.** Durability: a pending approval,
a drift record, and a taint observation survive process kill (R2/R3/R6
falsifiers). Latency: no new per-call network hop in the gate path; taint
and reputation checks are local lookups (targets, TBD owner: platform
owner). Alerting thresholds (deny-spike window/rate, expiry lead time):
TBD-with-owner (policy owner) — values are operator choice, listed under
"not designed". Every number in falsifiers below is a test assertion,
not a production claim (I8).

---

## R1. Policy stewardship loop

1. **Smallest complete design.** One generator command turns three
   already-observed signals — registry drift, simulate diffs, recert due
   — into an unsigned *draft* (full mandate file + draft tools file) in a
   caller-named output directory. The generator assigns: drifted tools
   stay blocked until sign-off (existing behaviour, unchanged lag
   semantics); new tools enter staged `side_effect` / untrusted (the
   import-matrix fail-closed default); `PrevVersionHash` chains to the
   current mandate digest; `Version` increments. Signing and compiling
   reuse the existing paths exactly, including the two-signature rule
   when the delta widens (MD-E006). Routine time-boxed widening is
   drafted as an attenuated child mandate (`Attenuate`) with a `Window`,
   not a root edit. *Rejected:* auto-apply on drift (removes the owner
   signature that makes the delta auditable); a patch-format delta
   (full-file draft reuses `sign`/`compile`/`simulate` unchanged).
2. **Reuse points.** Drift: `RegistrationStore.IsDrifted`
   (`registry.go:215`), `Inventory` (`registry.go:235`). Diff:
   `SimulateReceipts` (`simulate.go:102`) via `cmdReceiptsSimulate`
   (`cli.go:3388`). Classification evidence: `ClassifyProposals`
   (`classify.go:58`). Mandate fields: `ExpiresAt` (`compile.go:29`),
   `PrevVersionHash` (`compile.go:40`), `DataClasses` (`compile.go:42`),
   `ApproverRegistry` (`compile.go:43`), `RecertifyEvery`
   (`compile.go:44`), `BreakGlass` (`compile.go:49`). Recert state:
   `recertificationDue` (`mcp.go:2641`). Child widening: `Attenuate`
   (`attenuation.go:303`).
3. **New surface.** `agentid steward draft --sink DIR --mandate M
   --tools T --registrations DIR --out DIR` writes `report.json`
   (drifted tools with old/new schema digests, simulate summary,
   recert/expiry due dates, proposed additions with reasons) plus
   `mandate.draft.json` and `tools.draft.json`. Refuses to overwrite the
   input mandate; output dir must be absent or empty. No signing key is
   read by this command.
4. **Falsifier.** `TestStewardDraftWeeklyChangeDrill`: register tool T
   (schema v1), run gated calls; change T's schema and add tool U;
   run `steward draft`; assert the report names T drifted and U new,
   the draft stages U at `side_effect`/untrusted, and the draft file
   was machine-written (no fixture hand-edit step exists in the test).
   Then sign + compile in-test; assert a T-call at the new digest is
   denied before sign-off and decided by policy after.
5. **Slice order.** (a) report-only mode (no draft files) →
   (b) draft mandate/tools generation → (c) child-mandate (attenuated,
   windowed) draft variant.
6. **Invariants.** I1 (policy owner, weekly), I2 (weekly churn named +
   detector = registry drift), I3 (lag = drifted tool only denies;
   rest of mandate unaffected), I6 (draft path replaces hand JSON),
   I9 (sign-off drill), I10 (stranger-runnable command).

## R2. Contextual scope — taint propagation

1. **Smallest complete design.** A per-principal taint record joins, per
   read edge, the tool mapping's provenance and sensitivity tier into
   the principal's label set; per write edge, the gate joins the stored
   labels with the action's own mapping provenance and decides:
   stored-untrusted or a stored data class outside the mandate's
   `DataClasses` on an outward effect (`export`/`write`/… per closed
   effect set) → approval obligation or deny with reason code. Empty
   taint (no observations yet) does not trigger — only observed taint
   does; this keeps a first trusted read → write sequence passing
   without spurious approvals. Records persist append-only beside the
   sink and replay at wrapper construction, so the split-session case
   survives restart. Keys are principal-ref digests, not session ids —
   that is what makes session B inherit session A's labels.
   *Rejected:* session-scoped labels (fails the split-session
   falsifier by construction); per-field argument-flow tracking (not
   observable at the MCP boundary; would need tool cooperation).
2. **Reuse points.** `ProvenanceTracker` two-point lattice, currently
   unwired (`provenance.go:26`, `JoinProvenance` `provenance.go:12`,
   tests `provenance_test.go:40` `TestProvenanceLattice`);
   `ToolMapping.Provenance` / `SensitivityTier` (`mcp.go:41`); provenance
   stamping in `actionFrom` (`mcp.go:1469`); declared classes
   `Mandate.DataClasses` (`compile.go:42`); approval obligation path via
   `ApprovalWorkflow.Request` (`approval_workflow.go:133`).
3. **New surface.** Internal `TaintStore` (load/save beside sink dir,
   same replay-at-startup pattern as `NewDurableApprovalWorkflow`,
   `approval_workflow.go:87`); config field `taint_store_dir`
   (optional; when unset, taint is in-memory and labelled as such in
   receipts); receipt outcome field `taint` (joined provenance + classes
   considered). No new CLI command in the first slice; `doctor` gains a
   taint section in slice (c).
4. **Falsifier.** `TestTaintSplitSessionAcrossRestart`: principal P
   reads via an untrusted/sensitive-tier tool (allowed); wrapper is
   reconstructed over the same sink; session B (same principal) calls
   an allowed `export` tool → deny-or-approval-required receipt naming
   taint. Controls: a different principal is unaffected; trusted-only
   reads followed by the same export pass static checks. Also assert a
   corrupt taint store fails closed to "untrusted observed" (deny
   outward), mirroring the lattice's missing = untrusted rule.
5. **Slice order.** (a) wire tracker in-memory per principal →
   (b) durable store + replay → (c) `DataClasses` mismatch deny +
   doctor surface.
6. **Invariants.** I4 (the valid-looking call is the design target),
   I7 (tracker labelled unwired today; this item is the wiring),
   I1 (policy owner declares classes), I3 (lag = taint only tightens).

## R3. Approval operations a team can run

1. **Smallest complete design.** Three fixes, in dependency order.
   (a) Make configured persistence load-bearing: today
   `persistLocked` swallows store errors (`approval_workflow.go:122`);
   when a durable store is configured, persistence failure fails the
   request/review operation closed instead of proceeding in-memory
   only. (b) Atomic consumption (D-19): workflow consume + replay-key
   consume in one store transaction, replacing the sequential
   two-step burn. (c) Non-amount rules (D-06): compiler projects
   effect/system `require_approval` selectors onto the existing
   predicate path instead of refusing (`compile.go:958` refusal is
   removed only for rules it can project; unprojectable rules still
   fail loudly). Queue/escalation rides the existing notifier
   interface: a pending request older than its role's TTL notifies the
   deputy role; `doctor` lists aged pendings by role. *Rejected:*
   a new approvals service (the HTTP handler and notifier already
   ship); in-memory-only escalation (lost on restart — the failure
   this item exists to remove).
2. **Reuse points.** `NewDurableApprovalWorkflow` preload
   (`approval_workflow.go:87`), `Consume` (`approval_workflow.go:480`),
   `Review` (`approval_workflow.go:342`); `ApprovalHandler`
   (`approval_http.go:32`: list/get/review); `ApprovalNotifier`
   (`approval_notify.go:16`), `SlackWebhookNotifier`
   (`approval_notify.go:23`); `MCPWrapper` consume site (`mcp.go:1592`);
   registry roles via `Mandate.ApproverRegistry` (`compile.go:43`).
3. **New surface.** `persistLocked` returns error (internal);
   `ConsumeApprovalAtomic(workflowID, replayKey)` on the durable store
   (internal); compile accepts selector-based `require_approval`
   (changed validation, `compile.go:952` region); config
   `approval_escalation` = per-role `{ttl, deputy_role, webhook_env}`
   (new optional config, validated at load); `doctor` approval-queue
   section.
4. **Falsifiers.** `TestApprovalKillRestartMidReview` (request created,
   process reconstructed over same store dir mid-pending, review +
   consume succeed, replay denied). `TestApprovalEscalationReachesDeputy`
   (fake clock past TTL, spy notifier receives deputy notification,
   no operator action). `TestNonAmountApprovalRuleEnforced` (mandate
   with `require_approval` effect=`delete`, system=X, no amount
   compiles; a delete on X without approval is gated; on Y is not).
   `TestApprovalConsumeAtomicOnReplayFailure` (replay-key failure
   leaves the workflow approval unconsumed and reusable once).
5. **Slice order.** (a) persistence-failure fail-closed →
   (b) D-19 atomic consume → (c) D-06 projection → (d) escalation +
   doctor queue.
6. **Invariants.** I5 (deputy path proven, not asserted), I1
   (approver/deputy roles), I3 (absent approver escalates instead of
   silently stopping work or inviting bypass), I9 (kill/restart drill).

## R4. Authoring a non-author can complete

1. **Smallest complete design.** Connect two shipped halves: import
   drafts already exist per harness; pack projections are still
   operator-authored. `pack build` gains an import-dir mode that
   generates per-harness projections from those drafts under the
   existing narrowing checks, so import → pack → compile is one path.
   `pack apply` stamps the pack digest into the gate config (loader
   field, mirroring `MandateDigest`), and receipts carry `pack_digest`
   when configured — closing the recorded gap that receipts do not yet
   carry it (`pack.go:16`). Template fetch already ships; no hosted
   service is designed here (operator layer). *Rejected:* a hosted
   template registry in core (service-side, operator choice); new
   authoring GUI (no surface in this binary today).
2. **Reuse points.** `cmdDoctorImportMatrix` (`cli.go:823`, 10
   descriptors); `BuildMandatePack` (`pack.go:58`) and projection
   narrowing `Validate` (`pack.go:149` region); `PACK-DIGEST` write
   (`pack.go:533`); template sign/verify/fetch (`cli.go:3210`
   `cmdTemplate`); config lineage pattern (`mcp.go:2043`).
3. **New surface.** `agentid pack build --import-dir DIR` (generates
   projections draft; still requires explicit `--out` sign-off via
   existing build+sign flow); config `pack_digest` (read-only stamp,
   set by `pack apply`); receipt `pack_digest` field (omitted when no
   pack configured — legacy receipts unchanged).
4. **Falsifier.** `TestColdStartImportToFirstDeny`: synthetic
   shape-faithful harness fixture → import-matrix drafts → pack build
   from drafts → sign/compile → a gated call denied with verified
   receipt carrying `pack_digest`. Honest limit, stated in the test
   doc comment: fixtures are synthetic and no real harness client is
   executed (the LIMITATIONS import-matrix limit); the stranger-with-a
   -clock criterion is a drill protocol (steps + stopwatch recorded),
   satisfied by external evidence under R10, not by this test.
5. **Slice order.** (a) projections-from-import generation →
   (b) config stamp + receipt field → (c) cold-start drill protocol
   doc + timed run recorded as evidence.
6. **Invariants.** I10 (stranger, timed), I6 (safe path shorter than
   hand JSON), I1 (integrator role), I8 (synthetic labelled synthetic).

## R5. Surfaces beyond MCP-wrapped calls

1. **Smallest complete design.** Two parts. (a) Scope honesty made
   mechanical: `doctor coverage` output gains an explicit
   `scope` statement ("gated paths: MCP-wrapped calls only; unwrapped
   paths are out of scope by design" — mirroring REAL-WORLD-GAPS
   phrasing) and grades any configured direct-API/browser path
   UNCOVERED with an owner, reusing the existing coverage predicate.
   (b) One maintained thin client, not an SDK family: a stdlib-only
   example client for the existing HTTP decision endpoint
   (`hook-serve`), documented as plain HTTP calls. *Rejected:*
   resurrecting the deleted Python/TS framework adapters in this
   design — that reverses the recorded Go-only removal decision and
   needs an operator choice (listed below); browser/computer-use
   gating surfaces (no transport in this binary today; operator
   choice, not designed here).
2. **Reuse points.** Coverage grading (`doctor coverage`, `cli.go:4099`);
   HTTP gate `hook-serve` + `docs/reference/http-gate.md` contract
   (recorded in LIMITATIONS Python-removal bullet); adapter contract
   scenarios `RunAdapterContractScenarios`
   (`adapter_contract.go:188`) as the client conformance shape.
3. **New surface.** `doctor coverage` JSON: `scope` string + per-path
   `surface` classification. Example client under `examples/` (new,
   non-production-labelled). No new gate endpoint.
4. **Falsifier.** `TestCoverageScopeStatement`: fixture config with a
   direct-API path → coverage exits 1, names the path UNCOVERED with
   owner, and emits the scope statement; `TestHookServeExampleClient`
   (if slice b lands): example client completes one gated allow + one
   deny against a real `hook-serve` fixture server.
5. **Slice order.** (a) scope statement + surface grading →
   (b) example HTTP client (optional, after operator confirms the
   no-SDK line).
6. **Invariants.** I8 (scope denominator on every claim surface),
   I7 (unwrapped = labelled, not implied covered), I1 (integrator).

## R6. Deployment shape beyond one host (D-04, D-05, D-13, D-16)

1. **Smallest complete design.** Containments only; multi-host CAS
   stays D4-deferred and is not designed here. (D-04) Shared
   `attestation_bindings_file`: OS file lock held across
   check+append, plus re-read before commit when the file changed —
   two processes sharing one file either serialise or fail closed,
   never double-commit a replay. (D-05) Periodic compaction inside
   the existing append path when live bindings fall below a size
   threshold (the startup rewrite-only-live logic, run inline).
   (D-16) Shadow-report-on-pure-expiry: a timer in the serve-mode
   entrypoints (not the library constructor — construction writes
   were deliberately removed in P8-B rounds) writes the trial report
   when the clock passes expiry with no reload/call. (D-13) CI job
   for `optional/spire` (today `ci.yml`/`pages.yml`/`release.yml`
   only — verified by listing `.github/workflows/`). *Rejected:*
   moving bindings into the ledger store in this item (larger
   migration; lock+re-read is the containment D-04 asks for).
2. **Reuse points.** Bindings append (`appendAttestationBindingsLocked`,
   `mcp.go:2911`) and startup compaction (`mcp.go:2988` region);
   replay/commit (`bindAttestation` `mcp.go:2776`, `commitAttestations`
   `mcp.go:2820`); shadow report export (P8-B `WriteShadowTrialReport`,
   LIMITATIONS P8-B round 10–11); SQLite ledger shared-store verdict
   (P18, recorded in REAL-WORLD-GAPS R6).
3. **New surface.** Optional config `attestation_bindings_lock_timeout`
   (internal default if unset); serve entrypoints gain the expiry
   timer (no CLI change; `agentid shadow report` already exists);
   `.github/workflows/ci.yml` gains a spire-module job.
4. **Falsifiers.** `TestTwoReplicaSharedBindings` (two wrappers, one
   bindings file, concurrent attestation commits: exactly one commit
   per nonce, replay denied on both). `TestBindingsCompactionKeepsLive`
   (fill, expire, trigger append: file shrinks, live bindings intact).
   `TestShadowReportOnTimePassage` (fake clock advanced past expiry in
   a serve harness with no reload and no call: report file appears).
   Denominator honesty (I8): two processes on one host — labelled
   synthetic/local, not a multi-host claim.
5. **Slice order.** (a) D-13 CI job (trivial, independent) →
   (b) D-04 lock + re-read → (c) D-05 inline compaction →
   (d) D-16 serve-entrypoint timer.
6. **Invariants.** I9 (kill-one-replica continuity), I8 (denominators
   labelled), I2 (long-running gate is the decay case for D-05/D-16).

## R7. Broker and environment-check depth (D-17, D-18, reputation)

1. **Smallest complete design.** (D-17) Broker gains an exchange mode:
   `SecretProvider` stays for static secrets; a new exchange provider
   performs the token-exchange call and the lease expiry is
   `min(lease TTL, exchanged-token expiry)`. Note the boundary: token
   -exchange *verification* already ships (`VerifyTokenExchange`);
   what is missing is minting scoped leases through exchange.
   (D-18) `LeaseBinding.Kind` gains sender-constraint kinds
   (`dpop_thumbprint`, `mtls_cert_digest`); `SecretForBinding` already
   checks binding and gains the proof-digest comparison. (Reputation)
   A signed, digest-pinned reputation file (package/URL pattern →
   verdict) checked pre-policy as a deny obligation with a reason
   code; appeal = a signed, scoped, expiring exception record in the
   lifecycle-record pattern. *Rejected:* an online reputation service
   (operator layer; the gate consumes signed files like the approver
   registry); name-only matching without version scope on exceptions
   (an appeal must not become a standing allow).
2. **Reuse points.** `LeaseBroker` (`broker.go:19`), `IssueWithBinding`
   (`broker.go:348`), `resolveLocked` (`broker.go:231`),
   `SecretForBinding` (`broker.go:425`), `RevokeSystem`
   (`broker.go:497`); client-credentials exchange transport
   `OAuthConnector.exchange` (`connector.go:90`); verification
   `VerifyTokenExchange` (`oauth_token_exchange.go:62`); pinned-file
   pattern `RegistryRef` (`compile.go:211`); signed-record pattern
   `KillSwitchRecord` (`lifecycle.go:155`).
3. **New surface.** Broker provider interface extension (internal);
   `LeaseBinding.Kind` values `dpop_thumbprint`/`mtls_cert_digest`
   (additive); config `reputation_file` + `reputation_trusted_keys`;
   exception records under the lifecycle dir (`lifecycle reputation
   exception` CLI subcommand, slice c).
4. **Falsifiers.** `TestBrokerExchangeLeaseCappedByTokenExpiry`
   (fixture RFC 8693 endpoint; lease secret is the exchanged token;
   effective expiry = min of the two). `TestSenderConstrainedLease`
   (wrong proof digest → resolve denied; correct → allowed; revoked
   system → denied). `TestReputationDenyWithAppeal` (listed package
   denied with reason code; signed unexpired exception for
   name+version allows; expired exception denies again).
5. **Slice order.** (a) D-18 binding kinds (smallest, no network) →
   (b) D-17 exchange provider → (c) reputation file check →
   (d) exception/appeal records.
6. **Invariants.** I4 (valid-looking risky install/fetch), I1
   (security owner), I9 (revoke + appeal drills), I7 (exchange
   verification shipped ≠ exchange minting shipped — labelled).

## R8. Trust interop without us

1. **Smallest complete design.** A second verifier as a separate
   stdlib-only Python program (`tools/verifier/`) that consumes the
   published P20 vectors and live receipts/bundles plus a trusted-keys
   file, replicating the canonical-JSON rules from the spec
   (`CanonicalJSON`, `canon.go:28`, is the reference encoding — the
   verifier implements the documented rules, it does not import Go).
   Verdicts mirror Go exactly, including: a `pending_pq` receipt
   reports pending (distinct exit code), never plain valid — the
   ML-DSA leg is reported pending, not verified, in verifier v1
   (labelled limit). Real-TSA consumption is a procedure, not code:
   pinned CA file + `verify-tsa` / CMS path already shipped; the
   external evidence owed is a real TSA response against a pinned
   chain (operator-provisioned, listed below). Per-customer key
   separation (option 6) is not designed here beyond the existing
   per-deployment external signer/KMS commands. *Rejected:* a second
   Go binary calling the same library (not independent — the point is
   a different implementation of the published format); implementing
   ML-DSA-65 verify in v1 (scope; pending reporting is honest).
2. **Reuse points.** `testdata/p20-receipt-vectors.json` +
   `TestP20ReceiptVectors` (`p20_vectors_test.go:42`);
   `VerifyChain` (`ledger.go:383`); `VerifyReceiptExternal`
   (`httpapi.go:119`); `cmdVerifyTSA` (`cli.go`, in-process pinned-root
   verification); canonical rules `CanonicalJSON` (`canon.go:28`).
   Note: `tools/py-reference` sources were removed 2026-12-12
   (only `__pycache__` remnants remain on disk) — nothing to reuse
   there; the verifier is new code against the published vectors.
3. **New surface.** `tools/verifier/verify.py` (new; CLI:
   `--receipts FILE|DIR --keys keys.json`, exit 0 valid / 1 invalid /
   3 pending-leg-unverified, mirroring `evidence verify` semantics);
   a committed parity table `tools/verifier/expected-verdicts.json`.
4. **Falsifier.** CI job `TestCrossVerifierParity`: the Python
   verifier runs over every P20 vector plus tampered variants
   (digest flip, signature flip, pending-PQ) and its verdicts equal
   the committed parity table; a tampered body is invalid in both
   implementations. Denominator (I8): parity is over the vector set
   (n = vectors in `testdata/p20-receipt-vectors.json`), stated in
   the job output, not over production traffic.
5. **Slice order.** (a) verifier over P20 vectors → (b) bundle/chain
   mode → (c) parity table + CI. TSA provisioning stays external.
6. **Invariants.** I10 (auditor without us), I8 (vector denominator),
   I4 (pending never reads as valid), I7 (published-but-not-cross
   -verified is today's label; this item removes it for receipts).

## R9. Owner-facing operations

1. **Smallest complete design.** Pull-first alerting, matching the
   core's no-listener seam: `agentid doctor --alerts` computes current
   alert events from data the gate already records — registry drift,
   recert due (`recertificationDue`), mandate expiry approach,
   deny-spike over the sink tail — and emits JSON for an operator's
   existing scheduler/webhook to consume. A push notifier reuses the
   `ApprovalNotifier` interface shape generalised to (title, body) for
   serve-mode processes that want it; dedupe state (which
   mandate-version alerts already fired) lives in one small state
   file beside the sink. Timed drills are designed as test scenarios
   over the existing lifecycle CLI (kill-switch activate/reenable,
   break-glass request→grant→activate→begin-review→close), run by a
   non-author fixture operator, elapsed times recorded — no threshold
   is invented in this doc. *Rejected:* a daemon/watcher process in
   core (contradicts the no-listener constraint; `doctor` pull +
   operator scheduler is the smallest complete loop); threshold
   values baked into code (owner choice, below).
2. **Reuse points.** `SlackWebhookNotifier` (`approval_notify.go:23`)
   pattern; SIEM receipt post (`postToSIEM`, `ledger.go:634`) as the
   existing outbound-evidence precedent; `IsDrifted`
   (`registry.go:215`); `recertificationDue` (`mcp.go:2641`);
   `cmdDoctor` (`cli.go:1119`); lifecycle CLI
   `lifecycle kill-switch|break-glass|recert` (`lifecycle_cli.go:16`).
3. **New surface.** `agentid doctor --alerts --sink DIR --config
   mcp.json [--out FILE]` (JSON events: kind, role, since, evidence
   digests); config `alert_role` (name routed to, defaulting to the
   approver-registry owner role); alert-state file
   `<sink>/alert-state.json` (dedupe; corrupt = re-emit, never suppress
   silently — labelled).
4. **Falsifiers.** `TestDoctorAlertsFireOnDriftAndRecert` (drifted
   tool + past-due recert in fixtures → both events present with role
   and digests; second run emits no duplicates while state file
   intact). `TestIncidentDrillTimed` (scripted non-author path:
   drift alert → `steward draft` (R1) → sign → compile → enforce;
   break-glass open then close via lifecycle CLI; asserts receipts
   exist for each step and records elapsed wall time in test output —
   reported, not asserted against an invented bound).
5. **Slice order.** (a) `doctor --alerts` (drift + recert + expiry) →
   (b) deny-spike → (c) push notifier + dedupe state →
   (d) timed drill scenarios.
6. **Invariants.** I9 (timed reversibility drills), I5 (named role
   reached), I2 (drift/recert/expiry reach a role), I1 (on-call role).

## R10. Pilot evidence — format and checker only

1. **Smallest complete design.** An evidence bundle format the pilot
   (external, not manufactured here) will produce, plus a checker a
   reviewer can run without trusting the producer:
   `agentid-pilot-evidence/v1` manifest {binary version + digest,
   config digest, deployment shape, hosts n, window dates} and
   artifacts[] {kind, path, sha256, denominator {n, hosts,
   synthetic|production}} and claims[] {claim text, artifact digests}.
   `agentid doctor pilot --bundle DIR` validates digests, denominator
   presence, synthetic/production labelling, date window, and the
   existing well-formed `sha256:<64hex>` evidence-digest rule, and
   emits a verdict JSON. A bundle labelled synthetic passes format
   checks and is reported synthetic — it can never be read as
   production evidence by the checker.
2. **Reuse points.** G3/G4 evidence flags and digest rules
   (`doctor coverage`, `cli.go:4099` usage; LIMITATIONS P8-B);
   coverage-evidence templates `docs/reference/coverage-evidence.md`;
   shadow trial report format (P8-B); `doctor` exit-code conventions
   (1 on any failure item).
3. **New surface.** `agentid doctor pilot --bundle DIR` (new);
   bundle format spec'd in this doc's appendix terms above (full
   schema is an implementation artifact of the slice, versioned
   `agentid-pilot-evidence/v1`).
4. **Falsifier.** `TestPilotEvidenceChecker`: synthetic fixture bundle
   passes format, verdict says `synthetic: true`; tampered artifact
   (digest mismatch) fails; artifact missing denominator fails;
   production-labelled bundle with synthetic-shaped denominators is
   reported, not silently accepted (checker flags label/denominator
   mismatch for the reviewer).
5. **Slice order.** (a) format + checker → (b) claims-mapping section.
   Pilot production itself: external-only, no slice.
6. **Invariants.** I8 (denominators are the format's spine), I10
   (auditor-runnable check), I7 (checker distinguishes labelled
   synthetic from production).

---

## Cross-cutting failure semantics

- Persistence configured but failing → fail closed at the operation
  boundary (R3), never silent in-memory continuation. Corrupt taint
  store → treated as untrusted-observed (R2). Corrupt alert-state →
  re-emit (R9). All three choices err toward visibility/denial, and
  each is falsifier-tested.
- No item adds a network listener to core; outbound notification stays
  interface-shaped (`ApprovalNotifier`) or scheduler-pulled (`doctor`).
- Schema additions (`pack_digest` on receipts, `taint` outcome) are
  additive-optional so legacy receipts verify unchanged; golden
  vectors regenerate in the same slice with the digest pin updated
  (the P20 pattern).

## Implementation order (limiting-factor leverage)

1. **R3 slices a–b** (persistence fail-closed, D-19 atomic consume) —
   pulled first because R1's sign-off and R9's drills both assume
   approvals survive restart; in-flight loss is the cheapest data-loss
   class to remove. Small, independent of everything else.
2. **R1** (stewardship) — the weekly-change cliff is the adopter
   blocker named first in REAL-WORLD-GAPS; depends on R3 only for
   drill trust.
3. **R2** (taint wiring + persistence) — closes the valid-looking-call
   class; independent of R1.
4. **R9** (alerts + timed drills) — consumes R1/R3 signals; useless
   alerting before the signals exist.
5. **R4** (pack-from-import, receipt digest) — first-run experience;
   independent, can parallel R2.
6. **R6** (D-13, D-04, D-05, D-16 containments) — deployment-shape
   readiness; D-13 first (trivial).
7. **R7** (D-18, D-17, reputation) — broker depth; reputation data
   source is an operator choice that may gate slice c.
8. **R5 slice a** (scope statement) — cheap honesty; slice b waits on
   operator choice. (Slice a can be pulled forward with step 1 at
   near-zero cost.)
9. **R8** (second verifier) — auditor interop; independent, larger.
10. **R10 checker** — format/checker anytime; pilot evidence itself is
    external and gates nothing in-repo.

Ordering note: this refines (does not contradict) REAL-WORLD-GAPS'
R1→R10 order by pulling R3's no-loss slices ahead of R1 on a stated
dependency: stewardship sign-off is only as trustworthy as approval
persistence.

## Not designed / needs operator choice

Honest list — decisions this doc does not invent:

- **Hosted template distribution / control-plane service** (registry,
  approvals service, evidence index, pack hot-reload): commercial
  operator layer per LIMITATIONS; only the gate-side client was
  designed/shipped. R4/R6 design the client side only.
- **TS/Python framework SDKs and browser/computer-use surfaces**
  (R5): reverses or extends the recorded Go-only removal; needs an
  operator decision on surface and maintenance ownership.
- **Real external TSA provisioning** (R8): pinned CA, TSA credentials,
  rotation — external evidence owed; checker paths already ship.
- **Per-customer key separation** (R8, PROGRAM-STATE option 6):
  design-first open item; existing per-deployment external signers are
  the containment today.
- **Reputation data source and distribution** (R7 slice c): the signed
  -file format is designed; who publishes lists, and how often, is an
  operator/product choice. D-18's DPoP-vs-mTLS per downstream follows
  the D-18 survey trigger.
- **Alert thresholds** (R9): deny-spike window/rate, expiry lead time,
  escalation TTLs — TBD-with-owner (policy owner role in the adopting
  org); code takes them as config, defaults are the adopter's choice.
- **Multi-host / multi-region evidence chains** (R6): D4-deferred by
  recorded design; this doc designs single-host multi-process
  containments only.
- **R10 pilot itself**: external adopter evidence; format/checker
  designed, production of evidence is not planned or manufactured here.

## Vision trace

| Source element | Lands in |
|---|---|
| R1 stewardship loop | §R1 |
| R2 contextual scope / taint | §R2 |
| R3 approval operations (+D-06, D-19) | §R3 |
| R4 non-author authoring | §R4 |
| R5 surfaces beyond MCP | §R5 |
| R6 deployment shape (+D-04, D-05, D-13, D-16) | §R6 |
| R7 broker depth (+D-17, D-18) + reputation | §R7 |
| R8 second verifier, TSA, key separation | §R8 |
| R9 owner alerting + timed drills | §R9 |
| R10 pilot evidence format/checker | §R10 |
| I1–I10 | per-item invariant lines; I8 in NFR + R10 |
| Option 8 (taint) | §R2 |
| Option 9 (stewardship, child widening) | §R1 slice c |

*Elaborations beyond the vision source are labelled inline as slice
choices; anything needing an operator decision is in "Not designed"
above rather than decided here.*
