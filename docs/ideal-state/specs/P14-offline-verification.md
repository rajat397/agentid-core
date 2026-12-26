<!-- Normative spec P14. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P14. Anyone can verify offline, and re-derive the verdict

**Rev 2026-12-26 (P14-A):** shipped: exit precedence 1>2>3>0 with `--historical` (authority_now labeled, exit 0 only with flag); key-trust modes (pinned / self-consistency explicit / default UNVERIFIED with not_checked signer_keys); missing-key problems classify to UNVERIFIED not INVALID; bundle verdict re-derivation (VF-E007: envelope recompute + shared Validate core, authority-escalation diffs only); loader bounds (32MiB bundle, 256MiB sink, JSON depth 512, kid filename sanitization); zero-network recording-server falsifier. Remaining: full CheckReport struct for bundle path (checked/not_checked lists beyond CLI lines), unknown bundle-version explicit-unsupported verdict shaping, HTTP exit-code equivalence.

**Rev 2026-12-22:** UNVERIFIED gets exit code 2 (never 0); `VALID_AT_DECISION_TIME` is a required report field and "refused" is defined as refusing the authority-now claim only (adversarial review findings 8, 9).

**Rev 2026-12-22 (round 3):** R07 now makes the verdict and the exit code agree for `VALID_AT_DECISION_TIME`: without `--historical` the reported verdict is UNVERIFIED (exit 2), never VERIFIED; with it, exit 0 while the report still labels the authority as historical (pass-3 P3-13).

**Impact:** core. **Invariants touched:** I6.

## P14.1 Scope and conformance target

This point governs the verifier: its purity (no network), the completeness of its report, re-derivation, parsing safety, key trust and status-age reporting. It does not govern what the receipt binds (P13) or retention (P15).

Conformers: the **verifier** (CLI and HTTP), the **bundle exporter**, and any third-party verifier claiming P14.

## P14.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P14-R01 | MUST | Verification MUST perform zero external network requests. | I6 | T-P14-R01 | §E P14 §4 |
| P14-R02 | MUST | The report MUST account for every bound field as either checked or `not_checked` with a reason; the verdict MUST NOT say valid when something needed was not checked. | I6 | T-P14-R02 | §E P14 §4 |
| P14-R03 | MUST | The verifier MUST re-derive the verdict from the recorded inputs and compare it to the recorded decision; a diff MUST fail the verification. | I6 | T-P14-R03 | §E P14 §2 |
| P14-R04 | MUST | The verifier MUST parse the bundle as untrusted input: strict parsing, bounded sizes, no code execution, no path traversal or archive bombs. | I6 | T-P14-R04 | §E P14 §4 |
| P14-R05 | MUST | Keys supplied by the bundle itself MUST NOT be trusted unless the caller pins them (`--keys`) or explicitly requests self-consistency-only mode. | I6 | T-P14-R05 | §E P14 §4 |
| P14-R06 | MUST | Status age MUST be reported, not assumed fresh. Past max-age the report MUST carry `authority_now = VALID_AT_DECISION_TIME` with the age and MUST refuse the authority-now claim; "refused" means exactly that claim, never that the historical decision record is invalid (P4-R08). | I6 | T-P14-R06 | §E P14 §4, §A.5 C2 |
| P14-R07 | MUST | Exit codes MUST be 0 verified, 1 invalid, 2 UNVERIFIED, 3 pending PQ, so scripts never treat an unverified or pending leg as success. The verdict and the exit code MUST agree: when `authority_now` is `VALID_AT_DECISION_TIME` or `UNKNOWN` and the caller did not request `--historical`, the reported verdict MUST be UNVERIFIED (exit 2), never VERIFIED; with `--historical` the verdict MAY be VERIFIED (exit 0) but the report MUST still label `authority_now` as VALID_AT_DECISION_TIME. Exit 3 is `VERIFIED_PRIMARY_PQ_PENDING` only. Precedence when several apply: INVALID (1) > UNVERIFIED (2) > pending PQ (3) > VERIFIED (0). | I6 | T-P14-R07 | §E P14 §3 |
| P14-R08 | MUST | An unknown schema version MUST be an explicit unsupported result, never a best-effort parse. | I6 | T-P14-R08 | §E P14 §5 |
| P14-R09 | MUST | A missing signer key MUST yield `not_checked` and an UNVERIFIED verdict, never VERIFIED. | I6 | T-P14-R09 | §E P14 §5 |
| P14-R10 | SHOULD | The verifier SHOULD share the gate's sans-IO decision core so re-derivation is the same function; if it does not, the difference MUST be documented and itself tested. | I6 | T-P14-R10 | §E P14 §10, A6 |

## P14.3 Data model

```text
EvidenceBundle
  schema_version | receipts [] | chains [] | delegations []
  profile | mandate_bundle? | status_tokens [] | approvals []
  anchors [] | signer_keys [] | manifest (digests of each section)

CheckReport
  checked []CheckResult           // id, passed, detail
  not_checked []NotChecked        // id, reason ("no trusted key supplied", ...)
  rederived *Verdict | recorded Verdict
  status_age_at_verification duration
  authority_now  CURRENT | VALID_AT_DECISION_TIME | UNKNOWN   // REQUIRED
                 // CURRENT only within max-age and not revoked; VALID_AT_DECISION_TIME past
                 // max-age (historical validity only; the authority-now claim is refused)
  pq_legs {complete, pending}
  verdict  VERIFIED | VERIFIED_PRIMARY_PQ_PENDING | INVALID | UNVERIFIED
```

Exit codes: 0 VERIFIED (authority_now CURRENT, or VALID_AT_DECISION_TIME with `--historical`), 1 INVALID, 2 UNVERIFIED (including VALID_AT_DECISION_TIME or UNKNOWN without `--historical`), 3 VERIFIED_PRIMARY_PQ_PENDING. Precedence: 1 > 2 > 3 > 0.

CLI: `agentid evidence export|verify --file B --keys K [--require-anchors] [--historical]`; HTTP: `POST /receipts/verify`, `GET /v1/keys`.

## P14.4 State machines

Verification: `loaded → parsed → checked → rederived → reported`. Any parse or bound failure goes directly to `reported(INVALID)`. `not_checked` entries never block reaching `reported`, but they force `UNVERIFIED` (or `VERIFIED_PRIMARY_PQ_PENDING` when the only gap is the PQ leg). There is no state that upgrades `UNVERIFIED` to `VERIFIED` without additional artifacts.

## P14.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `VF-E001` | missing signer key | `not_checked` → UNVERIFIED |
| `VF-E002` | missing anchor under `--require-anchors` | INVALID |
| `VF-E003` | status stale | reported age; verdict UNVERIFIED (exit 2) unless `--historical`; no authority-now claim |
| `VF-E004` | unknown schema version | explicit unsupported |
| `VF-E005` | malformed canonicalization | INVALID with reason |
| `VF-E006` | bundle refers to unavailable artifact | `not_checked` with reason |
| `VF-E007` | re-derived verdict differs | INVALID |
| `VF-E008` | PQ leg pending | `VERIFIED_PRIMARY_PQ_PENDING`, exit 3 |

No error maps to allow/verified.

## P14.6 Security considerations

Mitigated: malicious bundle (strict bounded parser, no execution), self-crafted bundle with attacker keys (pinned keys), verifier trusting bundle-declared policy (policy digest checked against the mandate), network exfiltration during "offline" verification (no network by construction, tested in a network namespace). Not mitigated: a compromised verifier binary (signed releases, P19), and shared-core bugs if the verifier reuses the gate's code (A6 - documented).

## P14.7 Privacy considerations

The verifier runs entirely on the auditor's machine. The bundle is minimized to refs/digests and can be redacted with tombstones (P15). Verification output may contain system names and actor references: treat as confidential, and do not print raw payloads.

## P14.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Verification succeeds in a network namespace with no network. | A verifier that fetches JWKS or status during verify makes a request (local recording server sees a connection) and fails. | A URL embedded in the bundle is not fetched. |
| R02 | Full report lists every field checked. | A bundle missing an artifact yields `not_checked` and UNVERIFIED, never VERIFIED. | A verifier that prints VERIFIED with a `not_checked` entry fails. |
| R03 | Re-derived verdict equals recorded. | A tampered predicate value yields a diff and INVALID. | A bundle crafted so re-derivation differs only in a currently-unchecked stateful predicate is reported, not passed (open q1). |
| R04 | Malicious bundle with huge declared sizes is bounded and rejected. | Zip bomb / path traversal bundle fails without resource exhaustion. | Bundle content is never executed (a bundle embedding a script is inert). |
| R05 | Pinned keys verify. | Self-supplied attacker keys verify only in explicit self-consistency mode; default rejects. | A bundle that includes both attacker and real keys fails unless the real key is pinned. |
| R06 | Within max-age: age printed and `authority_now=CURRENT`. | A verifier that assumes freshness fails. | Past max-age: `authority_now=VALID_AT_DECISION_TIME` with the age and exit 2 by default; with `--historical` the historical verdict may be 0 but is never labeled current; status now revoked prints the revocation, never plain valid. |
| R07 | Verified ⇒ 0; UNVERIFIED ⇒ 2; pending ⇒ 3. | UNVERIFIED exiting 0, or pending implying 0, in a wrong implementation is caught. | Scripts consuming exit codes never treat 2 or 3 as success in the test harness. |
| R08 | Known versions verify. | Unknown version is unsupported, not parsed. | A v3 bundle claiming v2 fails. |
| R09 | Missing key ⇒ UNVERIFIED. | Missing key ⇒ VERIFIED fails. | Supplying an unrelated key still yields UNVERIFIED. |
| R10 | Shared core re-derives identically. | A verifier-only implementation with a divergence is caught by the same golden set. | The documented difference (if independent) has its own test. |

## P14.9 Conformance profile

`agentid-conformance/P14/v1-core`: P14-R01..R09. `v1-full`: adds R10. Claiming "offline verification" requires R01/R02/R07; claiming "re-derivable" requires R03. Claiming "trusted audit" additionally requires R05 and P13 conformance.

## P14.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P14-R01 | `shipped` | Offline bundles + CLI/HTTP verifier; no network in verification by construction (point file §9; LIMITATIONS S2-12/S2-13). Tests asserting zero requests are the evidence to check. |
| P14-R02 | `partial` | Check-report discipline is designed; `not_checked` handling is partial (`agentid_mismatch` no mismatch observed is not full reconciliation - LIMITATIONS). |
| P14-R03 | `shipped` | Bundle verification re-derives each allowed intent verdict with the gate's Validate core + envelope recompute (VF-E007); stateful-class diffs (approval/budget/sum) excluded by design, conservative diffs not failures. |
| P14-R04 | `partial` | Strict parsers and bounded input exist in places (`VerifyEvidenceBundle`, 1 MiB bounds on template/control-plane fetch); full bundle hardening is not evidenced. |
| P14-R05 | `shipped` | `VerifyEvidenceBundleTrustedKeys` + `--keys` ship (LIMITATIONS S2-13). |
| P14-R06 | `shipped` | authority_now reported (CURRENT/VALID_AT_DECISION_TIME/UNKNOWN); past max-age refuses authority-now claim (UNVERIFIED exit 2 default, VERIFIED label-retained with --historical); revoked/unverifiable -> UNKNOWN. |
| P14-R07 | `shipped` | Precedence 1>2>3>0 implemented and falsified (helper table + CLI stale/historical/missing-key/tampered cases); exit 3 reserved for VERIFIED_PRIMARY_PQ_PENDING. |
| P14-R08 | `partial` | Unknown version handling is not uniformly recorded; `VerifyEvidenceBundle rejects missing id` ships (S2-04). |
| P14-R09 | `partial` | CLI bundle path: missing-key problems classify to not_checked + UNVERIFIED exit 2 (falsified); HTTP receipt path still folds missing keys into invalid verdict (documented residual). |
| P14-R10 | `partial` | Bundle re-derivation shares the gate Validate core (falsified by VF-E007 tamper case); HTTP receipt verifier remains check-based (no re-derivation) — documented divergence. |

## P14.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | What exactly is "re-derive" when the receipt does not carry every input (stateful predicates need the receipt-time snapshot)? | Evidence | Needed before claiming V3. |
| 2 | Bundle size and redaction trade-offs for a 7-year retention horizon. | Evidence | Retention pilot. |
| 3 | How are trusted keys distributed offline without a hosted dependency (release-signed key bundles)? | Trust/distribution | Key distribution design. |
| 4 | Does the verifier share a sans-IO core with the gate (A6)? | Architecture | Implementation plan (strongly recommended). |

---
