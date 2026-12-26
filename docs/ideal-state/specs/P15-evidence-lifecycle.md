<!-- Normative spec P15. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P15. Evidence has a lifecycle

**Rev 2026-12-26 (P15-A):** shipped: chain-preserving tombstone mint + export-time redaction with tombstone-aware bundle verification (successor_head linkage, EV-E004 on broken links); signed legal-hold gate refusing erasure (EV-E003, fail-closed on unverified manifests); EV-E005 anchor-head-in-chain check in bundle verification; principal disclosure generator + CLI (allow+deny, pseudonym-filtered, no payloads); `--ledger` export key seeding (`--keys`) for complete offline bundles; retention load check (shorter-than-policy object lock refused, retention without WORM refused). Remaining: retention executor deletion-under-lock behavior (customer-side), spool alerting/drain, seq field, full CheckReport.

**Impact:** supporting (load-bearing for the second half of the job). **Invariants touched:** I6.

## P15.1 Scope and conformance target

This point governs retention, legal hold, erasure-with-tombstone, anchoring cadence, export and principal disclosure. It does not govern receipt content (P13) or verification (P14).

Conformers: the **evidence sinks**, the **retention executor** (customer-side), the **anchor job**, and the **disclosure generator**.

## P15.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P15-R01 | MUST | Evidence MUST be retained in customer-controlled immutable storage (WORM/object lock) or SIEM per the mandate's retention policy. | I6 | T-P15-R01 | §E P15 §2 |
| P15-R02 | MUST | Erasure of personal data MUST preserve the chain: a tombstone records the redaction, hashes remain intact, and the successor head is re-anchored. Erasure MUST NOT delete a chain link. | I6 | T-P15-R02 | §E P15 §4 |
| P15-R03 | MUST | Legal hold MUST override retention expiry; the hold manifest MUST be signed; a deletion attempt under hold MUST be refused and reported. | I6 | T-P15-R03 | §E P15 §4 |
| P15-R04 | MUST | Export MUST be complete, in an open versioned format, and verifiable offline (P14). | I6 | T-P15-R04 | §E P15 §4 |
| P15-R05 | MUST | Anchoring cadence MUST be policy; staleness MUST be a metric and MUST NOT be a decision dependency (verification never requires an anchor unless the caller asks). | I6 | T-P15-R05 | §E P15 §4 |
| P15-R06 | MUST | Disclosure to the principal MUST be plain language and MUST cover allowed and denied actions. | I6 | T-P15-R06 | §E P15 §2 |
| P15-R07 | MUST | A redaction without a tombstone MUST be a verification failure. | I6 | T-P15-R07 | §E P15 §4 |
| P15-R08 | MUST | Sink down ⇒ spool; spool full ⇒ fail closed consequential (P13-R10). | I7 | T-P15-R08 | §E P15 §5 |
| P15-R09 | MUST | An anchor stamp whose head does not match the chain head MUST fail verification. | I6 | T-P15-R09 | §E P15 §7 |

## P15.3 Data model

```text
RetentionPolicy { retain_for duration; legal_hold *HoldManifest; redaction RedactionPolicy }
HoldManifest { matter; custodian; signed_by []Signature; until? }
Tombstone { receipt_id; redacted_fields []; reason; executed_by; executed_at; successor_head }
DisclosureReport { principal; period; actions []DisclosureEntry }  // plain language
```

Sinks: `evidence_dir`, `evidence_webhook`, `evidence_object_url` (+ lock mode/retain-until), `evidence_siem_url`. The retention executor runs customer-side; the tombstone manifest is the only sanctioned mutation of evidence.

## P15.4 State machines

Evidence object: `active → (retention_expired | legal_hold)`; under hold it cannot be deleted even at expiry; `redacted` (tombstone written, successor head re-anchored) is the only mutation path. A deleted object without a tombstone is `unlawful_deletion` - detected by verification, reported as a failure, never repaired silently.

## P15.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `EV-E001` | sink down | spool; alert at bound |
| `EV-E002` | spool full | fail closed consequential |
| `EV-E003` | deletion under legal hold | refuse + report |
| `EV-E004` | redaction without tombstone | verification failure |
| `EV-E005` | anchor head mismatch | verification failure |
| `EV-E006` | TSA down | anchoring queues; staleness metric |
| `EV-E007` | early deletion by retention executor | detected via object lock + signed hold manifest |

No error maps to allow.

## P15.6 Security considerations

Mitigated: silent evidence deletion (WORM + tombstones), privacy leak in receipts (refs only), legal-hold evasion (signed manifest checked), erasure destroying auditability (successor re-anchor), anchor trust (pinned TSA roots; external TSA is the trust improvement over an operator-signed bucket stamp).

Not mitigated: a compromised customer storage account (customer's trust root), TSA compromise (pinned roots + rotation runbook), and an offline auditor who never receives the bundle.

## P15.7 Privacy considerations

Data-subject rights execute customer-side. Redaction replaces sensitive values with tombstones; the chain stays verifiable. The disclosure report is plain language for the principal and MUST NOT leak other subjects' data.

## P15.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Evidence lands in locked storage with retention. | A sink without lock mode where policy requires WORM fails. | Retention shorter than mandate policy is refused. |
| R02 | Redact a subject's data: chain still verifies, tombstone visible. | Removing a hashed field without a tombstone fails verification. | A tombstone that changes the hash instead of recording the redaction fails. |
| R03 | Legal hold blocks deletion. | Deletion under hold is refused and reported. | A hold manifest without a valid signature does not block (and is flagged). |
| R04 | Export verifies offline. | An incomplete export fails. | Export missing a section digest fails the manifest check. |
| R05 | Verification without anchors succeeds; `--require-anchors` enforces. | A verifier that requires an anchor by default fails the offline case. | Stale anchor is a metric, never a silent pass as fresh. |
| R06 | Plain-language report lists allow and deny. | A report listing only denies fails. | Report does not reveal another principal's actions. |
| R07 | Tombstoned redaction verifies. | Untombstoned redaction fails. | A redaction with a tombstone but a broken successor link fails. |
| R08 | Sink down ⇒ spool. | Spool full with consequential continues; caught. | Spool alert at bound fires. |
| R09 | Matching head verifies. | Mismatched head fails. | An anchor from another chain fails. |

## P15.9 Conformance profile

`agentid-conformance/P15/v1-core`: P15-R01..R09 (all MUST). A deployment may claim "auditable evidence lifecycle" only with R02/R03/R04/R07 passing; otherwise the wording is "evidence exported".

## P15.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P15-R01 | `partial` | Sinks ship (fsync spool, webhook, object/S3 lock, SIEM); loader enforces retention horizon vs object-lock retain-until (shorter refused; retention without WORM refused). Remaining: retention executor deletion behavior is customer-side; compile does not stamp evidence_retention into deployment config yet. |
| P15-R02 | `shipped` | MintTombstone appends chain-preserving tombstone receipts (originals untouched); exports redact listed fields; bundle verification walks successor_head linkage across redactions (falsified incl. broken-link EV-E004). |
| P15-R03 | `partial` | HoldManifest type + signature verification shipped; erasure refused (EV-E003) under active covering holds and under unverified presented manifests (fail-closed). Remaining: hold-aware retention executor deletion paths (customer-side), hold registry. |
| P15-R04 | `partial` | `--ledger` export accepts `--keys` seeding so exported bundles verify offline (falsified end-to-end). Remaining: completeness gate when keys/delegations absent (export succeeds but verifies UNVERIFIED/INVALID downstream), minimization options beyond tombstone redaction. |
| P15-R05 | `partial` | Anchoring loop ships but is operator-scheduled; the demo anchor is an own mock, not an external TSA (LIMITATIONS). |
| P15-R06 | `shipped` | Disclosure generator + CLI (`receipts disclosure --principal`): pseudonym-filtered allow+deny plain-language entries, no payloads/amounts, cross-principal exclusion falsified. |
| P15-R07 | `shipped` | Redacted export without its tombstone fails bundle verification (falsified); SIG/ID bypass applies only to tombstone-covered fields with successor linkage. |
| P15-R08 | `partial` | Spool and fail-closed behavior ship per D5 framing (LIMITATIONS). |
| P15-R09 | `partial` | Standalone VerifyAnchor/VerifyBucketStamp check heads; bundle verification now also requires anchor head_hash in the bundle chain (EV-E005, falsified with foreign head). Remaining: TSA-flavor head membership uses same set (physical TSA anchoring cadence remains operator-scheduled, R05). |

## P15.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Who runs the retention executor at the customer (platform team per founder Q&A R9)? | Operator/customer | Deployment runbook. |
| 2 | Which external TSA, and how is its root distributed and rotated offline? | Evidence/ops | TSA provisioning (roadmap open q13). |
| 3 | What is the plain-language disclosure format, and where is it delivered to the principal? | Product | Disclosure UX design. |
| 4 | Legal-hold semantics across multiple customer-controlled stores: one manifest or per-store? | Evidence/ops | Multi-store pilot. |

---
