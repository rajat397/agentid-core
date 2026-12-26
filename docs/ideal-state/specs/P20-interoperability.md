<!-- Normative spec P20. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P20. Interoperability is the point

**Rev 2026-12-26 (P20-A):** shipped: published receipt conformance vectors (`testdata/p20-receipt-vectors.json`, pure verify-only data, digest-pinned in the claim artifact); formats registry (`docs/reference/formats.md`) documenting spec-name <-> wire-identifier mapping incl. the evidence alias; conformance claim artifact (`docs/reference/conformance-p20.md`) naming spec version, vector digest, and named tests; P20 rows in standards-conformance gaps. Remaining: second-language verifier (admitted absence), HTTP/mandate/pack vector sets, mechanical console-only gate.

**Rev 2026-12-22:** typo fix in §10 ("princple" → "principle") (adversarial review finding 22).

**Impact:** supporting. **Invariants touched:** I6.

## P20.1 Scope and conformance target

This point governs the openness of formats, conformance vectors, standards mapping, and verifier-first product discipline. It does not govern cryptographic correctness (P13/P14).

Conformers: the **format authors**, the **verifier**, and the **standards-mapping maintainers**.

## P20.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P20-R01 | MUST | Formats MUST be versioned and open, with an Apache-2.0 verifier as the reference. | I6 | T-P20-R01 | §F P20 §4 |
| P20-R02 | MUST | Conformance vectors MUST be language-neutral test data, never a second implementation disguised as vectors. | I6 | T-P20-R02 | §F P20 §4 |
| P20-R03 | MUST | The standards mapping MUST include a "where we are behind" section with honest statuses (implemented/partial/planned/design target/deferred/open). | I7 | T-P20-R03 | §F P20 §4 |
| P20-R04 | MUST | Verification MUST NOT depend on a hosted service. | I6 | T-P20-R04 | §F P20 §4 |
| P20-R05 | MUST | A conformance claim MUST name its spec version, vectors, and their results. | I7 | T-P20-R05 | §F P20 §4 |
| P20-R06 | MUST | A format change MUST be versioned so old artifacts still verify under their own version. | I6 | T-P20-R06 | §F P20 §5 |
| P20-R07 | MUST | Any product feature MUST be possible offline first; a console MUST NOT be the only way to verify or inspect. | I6 | T-P20-R07 | §F P20 §5 |
| P20-R08 | MUST | A standards status MUST NOT exceed its evidence: "partially implemented" is the maximum where the stack is partial. | I7 | T-P20-R08 | §F P20 §5 |

## P20.3 Data model

Formats: `agentid-receipt/v1`, `agentid-mandate/v1`, `agentid-pack/v1`, `evidence-bundle/v1`. Vectors: JSON fixtures + expected CheckReport + verifier CLI invocation. Standards mapping: rows with source quotation and status.

## P20.4 State machines

Format lifecycle: `draft → published → (superseded)` where `superseded` still verifies forever. A vector set: `proposed → reviewed → published`; a published vector is immutable (new expectations are a new version).

## P20.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `IO-E001` | format drift without version | reject release |
| `IO-E002` | vector/implementation divergence | vector is the arbiter; implementation fixed |
| `IO-E003` | console-only feature | reject (verifier-first rule) |
| `IO-E004` | standards overclaim | correct the claim |
| `IO-E005` | hosted dependency in verification | reject |

No error maps to allow.

## P20.6 Security considerations

Mitigated: verifying the wrong artifact (pinned vectors), trusting a bundle's self-declared keys (P14-R05), proprietary verification becoming a trust bottleneck (open verifier). Not mitigated: a customer choosing not to verify (product cannot force it).

## P20.7 Privacy considerations

Vectors contain synthetic data only. Published bundles in examples use demo keys and mock downstreams (LIMITATIONS: demo bundle path). No customer data in vectors.

## P20.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Formats documented with versions; verifier is open source. | A format only a proprietary tool reads fails. | The open verifier can read an artifact produced by an independent implementation of the vectors. |
| R02 | Vectors run as data by any harness. | A vector file that is actually a program fails review. | A vector that depends on Go-only behavior fails portability review. |
| R03 | Mapping has the honesty section. | Removing it fails the pre-commit gate (agent-identity C5 analog). | A row claiming "implemented" without a code reference fails review. |
| R04 | Verify with no network. | A verify path calling a hosted service fails. | DNS blackholed: verify still succeeds. |
| R05 | Claim names version and results. | A claim without vectors fails. | A claim listing passing vectors but skipping a failing one is rejected. |
| R06 | v1 artifact verifies after v2 exists. | Dropping v1 support fails. | A v1 artifact crafted to parse as v2 is rejected by explicit version dispatch. |
| R07 | Every capability has a CLI path. | A console-only capability is rejected. | Offline machine reproduces the console output. |
| R08 | Partial stack labeled partial. | A "full OAuth" claim with no issuer stack fails. | A status upgraded without evidence fails review. |

## P20.9 Conformance profile

`agentid-conformance/P20/v1-core`: P20-R01..R08 (all MUST). Claiming "interoperable" requires R01/R02/R04/R05. No second-language implementation is claimed; vectors are data for future ones.

## P20.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P20-R01 | `partial` | Apache-2.0 verifier ships; internal formats are versioned (`schema_version`), but the open published format with vectors is target (Go-only, no second-language verifier - LIMITATIONS). |
| P20-R02 | `partial` | Published receipt vectors ship as pure data (`testdata/p20-receipt-vectors.json`, digest-pinned); no second-language consumer yet (admitted). |
| P20-R03 | `partial` | Standards matrix now lives in-repo (`docs/reference/standards-matrix.md` §7 behind-section + conformance docs) with honest statuses; cross-repo consistency remains review-checked. |
| P20-R04 | `shipped` | Offline verification requires no hosted service (LIMITATIONS S2-12/S2-13; MANIFESTO's I6). |
| P20-R05 | `partial` | Conformance claim artifact exists (`docs/reference/conformance-p20.md`) naming spec version + vector digest + named tests; no certification implied. |
| P20-R06 | `partial` | Versioned schemas exist; v1/v2 verifier separate handling is partial (LIMITATIONS "Chosen migration"). |
| P20-R07 | `partial` | CLI-first product; the principle is not mechanically enforced. |
| P20-R08 | `partial` | Statuses are honest in the matrix; cross-repo consistency is partial. |

## P20.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Do we publish a conformance badge/checklist (CATEGORY §3 names it as a moat mechanism)? | Product | Distribution decision. |
| 2 | Which OAuth pieces are worth shipping vs left to the customer's IdP? | Standards/broker | Interop review. |
| 3 | NGAC usage remains cited-not-verified while ANSI/INCITS 499-2013 is paywalled - does this design rely on NGAC? (It does not; noted.) | Standards | None needed; recorded. |

---
