# Real-world usability gaps — from toy to adoptable

> **Historical audit (2026-12-27).** R1–R10 below were subsequently
> implemented slice-by-slice (see dated entries in
> `docs/LIMITATIONS.md`); present-tense "missing" claims in R3/R4/R6/
> R7/R8 sections are superseded there. Remaining externals: R4c/R9d
> stranger drills, R10 production pilot, R5b operator choice.

**Frame.** "Usable for real" means: a team that did not write this code can
adopt the gate, keep its policy true while their workflow changes weekly,
survive an incident/change drill, and prove decisions to an auditor —
without routing around the gate or rubber-stamping widenings.
Every item below traces to a verified limit (`docs/LIMITATIONS.md`),
a deferred item (`docs/ideal-state/DEFERRED.md`, D-##), or a saved
option (`docs/PROGRAM-STATE.md`, options 1–9). Primitives that already
ship are named so gaps are stated as *missing loops*, not missing parts.

## Limiting-factor order (fix in this order)

### R1. Policy stewardship loop — the weekly-change problem (Mike's question)
- Exists: mandate expiry/window/recert stamps, break-glass rule,
  approver registry (`compile.go`); registry schema-digest drift;
  `receipts simulate` (draft-vs-receipt diff); `classify propose/sign/apply`
  (raise-only stage proposals from observed downstream behaviour).
- Missing: nothing turns drift + simulate diffs + recert-due into a
  *drafted mandate delta* for the owner to sign. Weekly tool/schema
  churn is hand-edited JSON + signing ceremony (see option 9).
- Lag failure mode is the adopter's cliff: stale policy denies
  legitimate work (pressure to widen broadly / bypass unwrapped) or
  allows last month's assumptions.
- Acceptance (falsifier): timed weekly-change drill — new tool +
  schema change → generated draft delta → simulate diff → owner signs
  only. If a human hand-writes the delta, R1 is open.

### R2. Contextual scope — valid-looking, wrong-context calls (Mike's point 1)
- Exists: static per-call mandate checks (effects, predicates, budgets,
  approvals, data classes); `ProvenanceTracker` code.
- Missing: trust/sensitivity labels do not propagate through data flow
  across calls; tracker is unwired in the gate path (option 8). A
  letter-allowed call carrying another session's secrets passes.
- Acceptance: split-session falsifier — read untrusted/sensitive in
  session A → exfiltrate via allowed destination in session B must
  deny or require approval, across a restart.

### R3. Approval operations a team can actually run
- Exists: approval workflow with replay protection, durable replay
  marker/store, reason-coded denials.
- Missing: requests are not fully persisted (`LIMITATIONS`: workflow
  persistence partial; D-19 atomic workflow+ledger consumption — both since
  resolved by R3 slices a–b);
  (historical at R3 audit time: non-amount approval rules were refused at compile (D-06) — resolved by R3 slice c); no
  approver-facing queue/alerting/escalation — approvals are CLI-shaped,
  so an absent approver silently becomes a work stoppage or a bypass.
- Acceptance: kill/restart mid-approval loses nothing; approver-absent
  escalation drill reaches a named deputy without operator heroics.

### R4. Authoring that a non-author can complete
- Exists: signed templates + fetch, packs (`pack build|verify|apply`),
  harness import matrix (10 descriptors, dry-run drafts), doctor.
- Missing: mandate authoring still fragmented (delegation + profile +
  tool mappings; single-pack generation from import is partial —
  projections are operator-authored, receipts do not yet carry pack
  digest); no hosted/trusted template distribution service; hand JSON
  remains the default path. Time-to-first-deny for a stranger is the
  product metric nobody has measured.
- Acceptance: cold-start falsifier — a non-author, from import-matrix
  drafts only, reaches first correct denial + verified receipt,
  timed, with no repo-source reading.
- Drill protocol (R4 slice c, 2026-12-27): operator with no repo-source
  access runs, timed: (1) `doctor --import-matrix` on their harness
  config, (2) map real tools via tools/list, (3) `pack build
  --import-dir` + sign, (4) `pack apply` + `compile --pack-digest`,
  (5) first gated deny + `evidence verify`. Record wall time per step
  + every point where repo-source reading was needed (each is a bug).
  Executing this protocol needs an external operator — evidence owed
  under R10, not manufactured in-repo.

### R5. Surfaces beyond MCP-wrapped calls
- Exists: MCP gate/proxy/wrap, HTTP hook-serve (decision-only), Claude
  hook. Unwrapped paths are out of scope by design.
- Missing: most agent stacks do not route every consequential call
  through MCP; framework SDKs were removed (Go-only; Python adapters
  deleted 2026-12-12) and no maintained TS/Python client ships.
  Browser/computer-use and direct-API tool calls have no gated path.
- Acceptance: one real non-MCP framework agent gated end-to-end, or an
  explicit, tested statement of MCP-only scope in every claim surface.

### R6. Deployment shape beyond one host
- Exists: SQLite ledger, two-replica shared-store verdict (P18),
  overload shedding, timeouts.
- Missing: HA completion (option 3; multi-instance bindings sharing
  D-04, bindings compaction D-05, shadow-report-on-expiry D-16, CI for
  SPIRE module D-13); control-plane *client* only — the service side
  (registry/approvals/evidence index, pack hot-reload) is target;
  Windows ownership checks degrade (documented at v0.5.0).
- Acceptance: two-replica falsifier in the production deployment shape
  (not test-shaped stores), plus kill-one-replica continuity.

### R7. Broker and environment-check depth
- Exists: brokered credentials with bound leases, revocation.
- Missing: OAuth token exchange (D-17), sender-constrained leases
  (D-18); no package/URL reputation tier — installs and fetches are
  classified by effect only (compare depsguard's deterministic hook).
- Acceptance: brokered call through a real OAuth-exchange downstream;
  risky-package call denied by reputation verdict, with appeal path.

### R8. Trust interop an auditor can exercise without us
- Exists: offline verification, published receipt vectors (P20),
  KMS/HSM-command signers, rotation ceremony with dual control.
- Missing: no second-language verifier shipped (option 1; P20 vectors
  are published-but-not-cross-verified); no real external TSA anchor
  (local CMS only — hard blocker in `LIMITATIONS`); per-customer key
  separation is a design-first open item (option 6).
- Acceptance: independent verifier (not this binary) validates a
  receipt + bundle; anchor verifies against a real pinned TSA chain.

### R9. Owner-facing operations (the quiet week, not launch day)
- Exists: `doctor`, `explain`, reason codes on every receipt, OTel-
  compatible evidence output, disclosure/erasure (P15).
- Missing: no alerting to a named role on drift / recert-due /
  expiry / deny-spike; break-glass and revocation exist as mechanisms
  but no timed drill proves a stranger can execute them at 03:00.
- Acceptance: timed incident drill — drift alert → owner → draft →
  sign → enforce, and break-glass open/close, each with a clock.

### R10. One real deployment's evidence
- Exists: G3/G4 artifact formats + validators (P8); every measurement
  so far is synthetic/local (benchgate laptop numbers only).
- Missing: production evidence from a real adopter (option 7, D-15).
  This cannot be manufactured in-repo; it needs a pilot deployment.
- Acceptance: a pilot's artifacts validate under `doctor`, its
  audience (auditor) accepts the bundle, and the numbers replace the
  laptop numbers in public claims.

## Standing invariants — questions the first-principles agent must ask at every stage

Mike's move, generalised: refuse the happy path; ask who owns it when
the world moves, and what a *valid-looking* failure looks like.
Each invariant is a question that must be answered with evidence
(command/test/measurement) or the item stays labelled partial.

- **I1 · The adopter question.** Who is the end user by *role* (policy
  owner, approver, auditor, on-call), in whose calendar week, under
  what deadline? "The user" is not an answer.
- **I2 · The decay question.** What in the environment changes weekly
  (tools, schemas, resources, people) that this artifact assumes
  static? Name its owner, review/expiry, and drift detector — or admit
  none exists.
- **I3 · The lag question.** Between the world changing and the policy
  catching up, does it deny legitimate work or allow stale authority?
  Who feels it first, and what bypass does that pressure create?
- **I4 · The valid-looking question.** What does the worst *passing*
  call look like — letter-allowed, contextually wrong? If the design
  cannot describe it, it cannot stop it.
- **I5 · The absent-owner question.** The signer/approver is on leave
  (or gone). What expires, what halts, who deputises, and how is that
  proven — not asserted?
- **I6 · The friction question.** Is the safe path faster than the
  bypass (hand-edit JSON, widen everything, unwrap the call)? If not,
  the product fails behaviourally however correct the crypto is.
- **I7 · The wired-or-labelled question.** Does this primitive run in
  the gate path end-to-end, or is it test-only/unwired? Unwired code
  must be labelled unwired wherever it is mentioned.
- **I8 · The denominator question.** n = ? hosts = ? synthetic or
  production? laptop or fleet? Every number and every claim carries
  its denominator and its synthetic/production label.
- **I9 · The reversibility question.** Widen, narrow, revoke, rollback,
  break-glass, rotate: each exercised by a timed drill a non-author
  can run — mechanisms that exist only as types do not count.
- **I10 · The stranger question.** Can someone who did not write the
  code complete the adopter's task (adopt, update weekly, respond to
  incident, verify offline) from docs + CLI alone? Test with a clock.

### Stage gates (apply the invariants where they bite)

- **Design:** I1, I2, I4 — name the role, the weekly change, the
  valid-looking abuse before any schema is drawn.
- **Build:** I3, I6, I7 — lag behaviour and friction are implemented
  properties; reproduce the end-user path end-to-end, not unit tests.
- **Review:** I4, I5, I6 — adversarial pass from the adopter's seat:
  bypass pressure, absent owner, rubber-stamp test (can the owner
  approve without understanding the diff?).
- **Release/claim:** I8, I10 — denominators attached; would the claim
  survive Mike reading it aloud in his team's review?
- **Operate:** I2, I5, I9 — drift/recert/expiry reach a named role;
  drills are timed and repeated, not launch-day theatre.

**Falsifier for this whole list:** if a non-author team completes
R1–R10's acceptance drills unaided, the toy/product boundary is
crossed. Until then, each open item keeps its owner-visible label.
