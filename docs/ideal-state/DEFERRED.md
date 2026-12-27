# Deferred / future-module backlog

Every item deferred during P1–P6 implementation lives here so nothing is
silently dropped. Each entry: what it is, where it was deferred, what would
trigger doing it, and the owning point. Remove an entry only when implemented
and tested; update `IMPLEMENTATION.md`/`LIMITATIONS.md` in the same commit.

| ID | Item | Deferred at | Trigger / evidence needed | Owner point |
|---|---|---|---|---|
| D-01 | mTLS workload attestor module (`method=mtls`) | P6-A (R06 SHOULD) | A deployment shape whose workload identity is its mTLS client certificate; design the evidence format + verifier. | P6 follow-up |
| D-02 | Cloud workload-identity attestor module | P6-A (R06 SHOULD) | A cloud deployment pilot (GCP/Azure metadata identity) needing attestation without SPIRE. | P6 follow-up |
| D-03 | SPIRE binary wiring (`compile`/`mcp-serve` selecting SPIRE without custom code) | P6-A | A binary-only SPIRE deployment; needs attestor selection in compile/CLI (SPIRE adapter is a separate module today). | P6/P17 |
| D-04 | (contained 2026-12-27, R6 slice b) Multi-instance `attestation_bindings_file` sharing: OS file lock across re-read/merge/append in commitAttestations; two replicas serialise, never double-commit one nonce (TestTwoReplicaSharedBindings, one host — labelled synthetic/local, multi-host CAS remains D4-deferred). Entry retained numbered for traceability. | P6-A round 5 | - | R6 |
| D-05 | (resolved 2026-12-27, R6 slice c) Size-triggered inline compaction: appends past 256KiB run the startup rewrite-only-live compaction immediately. Entry retained numbered for traceability. | P6-A round 5 | - | R6 |
| D-06 | (resolved 2026-12-27, R3 slice c) Non-amount `require_approval` rules project to the `require_approval` predicate kind and discharge through the validator approval path (role/dual/trusted enforced); selector-less/tool-less rules still refuse loudly. Entry retained numbered for traceability. | P5-A/P6 follow-ups | - | R3 |
| D-07 | (removed) Resolved in P7-A: approval context/consumption hardening shipped there; ID retired so the numbering gap is explained rather than silent. | P7-A | - | P7 |
| D-08 | Explicit status reference on every delegation (`status_ref REQUIRED`, P2 §3) | P4-D | Compile attaches `status_list` today; hand-built/library delegations may still omit it. Requires delegation-schema change. | P2 follow-up |
| D-09 | P1 remaining partials (full v1 field consumption, gate-side re-derivation, opaque tool_schema arrays, provenance label surfacing, import-only tool mappings) | P1 tracker row | Point-by-point design items in `IMPLEMENTATION.md` P1 row; implement when P1 is revisited. | P1 follow-up |
| D-10 | P2-R05 operational partials (continuous reconciliation, live unresolved gauge, monthly sum_max bucketing, receipt-less holds) | P2 tracker row | Production budget-store operations at scale. | P2/P18 |
| D-11 | Direct `Act`/`Validate` callers must pass replay/allowlist hooks explicitly | P6-A | Only if a library-API deployment needs opinionated defaults; gate path wires them automatically. | P6 follow-up |
| D-12 | `RemovePQLeg` best-effort removal failures (drain-visible orphan residual) | P6-A final | PQ drain observes an orphan leg for a missing receipt; then surface/log removal failure. | P13/P18 |
| D-13 | (partially resolved 2026-12-27, R6 slice a) CI now runs an `optional-spire` job (vet + test). Still open: CI does not run scripts/commit-check.sh as a gate. | P6-A | Add commit-check job when CI next touched. | P18 operations |
| D-14 | P4-R02/R03/R04 other-path uniformity beyond gate/broker/approval (direct `Act`/`Validate` library callers) | P4-D | Only if a library deployment needs the uniform contract without the wrapper. | P4 follow-up |
| D-15 | G3/G4 evidence artifact *production* (formats + semantic validators + doctor file flags shipped in P8-B; producing a true allowlist/confinement artifact and auditing its contents against the live deployment remains pilot work) | P8.11 Q1/Q3, P8-B | A G3/G4 pilot deployment produces artifacts; doctor validates shapes and digests them into the report. | P8 follow-up/P18 |
| D-16 | Shadow-trial report persistence on pure time-passage expiry (serve-startup + reload-conclusion writes shipped in P8-B rounds 6-10 (claude-hook blocking exit-2 semantics included) via `shadow_report_path` config, reload-apply, and `agentid shadow report` CLI; construction no longer writes (reload candidates must not clobber); a write triggered solely by clock passage with no reload/call remains) | P8 §P8.4 | A long-lived shadow deployment needing expiry-triggered durable reports without any reload or operator step. | P8 follow-up |
| D-17 | OAuth token-exchange (RFC 8693) scoped leases | P9 §8 S4, P9.11 Q2 | Downstream/standards interop review (P20); broker today issues bound leases over provider-resolved secrets. | P20 |
| D-18 | Sender-constrained leases (DPoP/mTLS) | P9 §8 S5, P9.11 Q4 | Downstream support survey; leases today rely on TTL + binding + revocation. | P9 follow-up |
| D-19 | (resolved 2026-12-27, R3 slice b, durable-workflow path) Workflow consume + replay/nonce claims run in one durable SQLite transaction (`ConsumeApprovalAtomic`); a replay failure leaves the approval approved/reusable. Caveat: wrappers whose approval workflow has no durable store keep the sequential path (labelled in LIMITATIONS). Entry retained numbered for traceability. | P9 review finding 10, P12-R01 | - | R3 |
