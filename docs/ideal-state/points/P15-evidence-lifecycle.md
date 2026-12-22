<!-- Ideal-state point P15. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P15. Evidence has a lifecycle

**Impact:** supporting (load-bearing for the second half of the job: proof that does not disappear or leak). **Invariants touched:** I6.

### 1. Context and root
Proof that disappears fails the first half of the job; proof that leaks personal data fails the second. Evidence must be retained per policy, put on legal hold, erasable without destroying the chain, anchored over time, exportable in an open format, and disclosable to the principal in plain language.
Today [S]/[P]: evidence sinks ship (fsynced spool, webhook, object/S3 with Object Lock headers, HEC SIEM); an erasure-planner slice plans tombstones; anchoring is operator-scheduled and the demo anchor is an own mock, not an external TSA; RFC 3161 verification in-process against pinned roots ships.

### 2. Target behavior
- Customer-controlled immutable storage (WORM/object lock) or SIEM; retention and legal hold per mandate policy.
- Erasure of personal data that preserves the chain: a tombstone receipt records the redaction, hashes remain intact, and the successor head is re-anchored.
- External timestamp anchoring on a schedule (customer-selected TSA; trust material pinned in the bundle).
- Export in an open, versioned format.
- Plain-language disclosure to the principal: what the agent did, who allowed it, what was denied.

### 3. Interfaces and data model
```go
type RetentionPolicy struct { RetainFor time.Duration; LegalHold *HoldManifest; Redaction RedactionPolicy }
type HoldManifest struct { Matter string; Custodian string; SignedBy []Signature; Until *time.Time }
type Tombstone struct { ReceiptID string; RedactedFields []string; Reason string; ExecutedBy string; ExecutedAt time.Time; SuccessorHead string }
type DisclosureReport struct { Principal string; Period TimeRange; Actions []DisclosureEntry /* plain language */ }
```
Sinks: `evidence_dir`, `evidence_webhook`, `evidence_object_url` (+ lock mode/retain-until), `evidence_siem_url`. Lifecycle is executed by the sink (customer platform team), with the tombstone manifest as the only sanctioned mutation.

### 4. Invariants
- **Y1** Erasure never deletes a chain link: tombstone + recorded redaction + successor re-anchor.
- **Y2** Legal hold overrides retention expiry; the hold manifest is signed.
- **Y3** Export is complete and verifiable offline (P14).
- **Y4** Anchoring cadence is policy; staleness is a metric, never a decision dependency.
- **Y5** Disclosure to the principal is plain language and covers both allowed and denied actions.
- **Y6** Redactions are recorded; a redaction without a tombstone is a verification failure.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Sink down | Spool; alert at bound |
| Spool full | Fail closed consequential (D5); reads continue bounded |
| Legal hold misconfigured | Hold manifest signed and checked; a deletion attempt against a hold is refused and reported |
| TSA down | Anchoring queues; staleness reported |
| Erasure request mid-chain | Tombstone + successor re-anchor; verifier reports the tombstone |
| Retention executor deletes early | Object-lock plus signed hold manifest makes it detectable |

### 6. Security and privacy
Threats: silent evidence deletion, privacy leak in receipts, legal-hold evasion, erasure destroying auditability, anchor trust. Answers: WORM storage, signed hold manifests, tombstones, refs-not-payloads, pinned TSA roots, external TSA as the trust improvement over an operator-signed bucket stamp. Privacy: data-subject rights execute customer-side; the gate never deletes chain links.

### 7. Acceptance tests
Positive: redacting a subject's data leaves the chain verifiable and the tombstone visible; a legal hold blocks deletion.
**Negative controls:** a redaction that removes a hashed field without a tombstone must fail verification; a deletion attempted under legal hold must be refused; an anchor stamp with a mismatched head must fail; a bundle missing the tombstone but with a changed hash must fail.

### 8. Rollout slices
S1: retention policy field in the mandate + sink lifecycle wiring. S2: tombstone manifest + verifier support. S3: external TSA provisioning/rotation runbook execution with a real TSA. S4: disclosure report generator.

### 9. Today vs target
Today [S]/[P]: sinks shipped; Object Lock headers + bucket provisioning shipped; erasure planner partial; anchoring loop shipped but operator-scheduled; real external TSA is not claimed (own mock demo anchor; CMS verify against a Sectigo fixture).

### 10. Open questions
- Who runs the retention executor at the customer (platform team per the founder Q&A R9)?
- Which external TSA, and how is its root distributed and rotated offline?
- What is the plain-language disclosure format, and where is it delivered to the principal?
- Legal hold semantics across multiple customer-controlled stores: one manifest or per-store?

---

# F. Operating it (P16-P21)
