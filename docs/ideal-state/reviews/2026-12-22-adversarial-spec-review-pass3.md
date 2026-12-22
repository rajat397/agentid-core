# Adversarial review, pass 3: ideal-state specification

**Date:** 2026-12-22
**Artifact:** current split spec files `specs/P01…P21`, `SPEC-00-CONVENTIONS.md`, `SPEC-90-CLOSING.md` (post round-2 fixes).
**Prior passes:** `2026-12-22-adversarial-spec-review.md` (22 findings), `2026-12-22-adversarial-spec-re-review.md` (7 findings).
**Verdict:** **PASS** - no P0, no P1. Remaining: 8 P2 clarifications and 11 P3 editorial findings, all failing closed.
**Recommendation:** ready to implement against; fold the P2 rows into the next editorial version before publishing any conformance claim. None changes an ID or the 207 count.

## Round-2 findings N1-N7

All **FIXED** in the current text:

| # | Evidence | Note |
|---|---|---|
| N1 | `P03:22`, `:98` | Permission match is one element; bare grant allows, no match denies |
| N2 | `P05:32-40`, `P07:31-41`, `P09:38`, `P04:44-46`, `SPEC-90:77-81` | Single owner per shared type; `Approval` duplicate removed |
| N3 | `P05:96`, `LIMITATIONS.md:261` | R06 `partial`, gap named |
| N4 | `SPEC-00:5`, `:110-114` | Pre-release over the v1.0 snapshot |
| N5 | `SPEC-90:36` | Counts from the per-point files |
| N6 | `P13:21`, `:30`, `P11:29` | Single read exception, cross-referenced |
| N7 | `P01:23`, `:56`, `:94-95`, `:159` | `unknown_effect_rule` in schema, requirement and vector |

## Regression checks

- Count recomputed from all 21 requirement tables: **190 MUST + 17 SHOULD + 0 MAY = 207**, matching `SPEC-90:38-61` and `00-INDEX:35`. IDs sequential, nothing renumbered.
- Every point's §8 has exactly one vector row per requirement, including all 17 SHOULDs.
- No MUST weakened in round 2; no new fail-open branch; no dangling cross-reference; no shared type defined twice.
- One today-label lacks LIMITATIONS support: P2-7 (the claims-gate "green" claim).

## New findings

### P2 (should fix)

| # | Finding | Evidence | Smallest fix |
|---|---|---|---|
| P2-1 | P1-R03 both denies and routes an unknown effect class to approval; no rule says approval never substitutes for a grant | `P01:23`, `P01:159`, `P11:22`, `P11:56`, `P07:18` | Fold `unknown_effect_rule` into the routing clause; add "approval is an obligation on a granted request, never a substitute for a missing grant" |
| P2-2 | P11-R05 references a mandate "stage ceiling" that no schema defines | `P11:25`, `P11:89`, `P16:45`, `P01:41-65` | Add `stage_ceiling` to the Mandate schema and R01's field list, or name the exact owner field |
| P2-3 | Retired-key overlap rule contradicts offline historical verification | `P04:25`, `P19:36`, `P19:21`, `P14:19`, `P14:23`, `SPEC-90:16` | Scope the overlap rule to online current-authority checks; offline historical verification uses pinned published keys |
| P2-4 | Two receipt MUSTs are unsatisfiable under signer-down | `P01:32`, `P04:27`, `P13:21`, `P13:68`, `P04:76` | Add "(receipt subject to P13-R01(a))" to P1-R12 and P4-R07, or one precedence sentence in P13-R01 |
| P2-5 | R01/R09 narrowed to "consequential verdict" while (b) treats reads as an exception; "read" is undefined between the vocabularies | `P13:21`, `P13:30`, `P11:29`, `P11:52`, `VISION.md:109` | Define "read" in R01(b) as stage `read` with a non-consequential effect class (export excluded), then justify or drop the narrowing |
| P2-6 | Receipt outcome state machine contradicts the body digest and append-only storage | `P13:23`, `P13:52`, `P13:29`, `P13:62`, `P12:22` | State that a result is a new `prev_hash`-linked receipt while the intent receipt stays `allowed_pending`; redraw §4 across receipts |
| P2-7 | P21 claims the claims gate is green while this corpus records it failing | `P21:76`, `P21:78`, `SPEC-90:131` | Relabel `partial` and name the failing files, or scope the statement to `docs/ideal-state` |
| P2-8 | Reserved-key list omits `provenance` and `tool_manifest_digest` | `P10:39-40`, `P10:46-47`, `P05:42`, `P10:21`, `P10:25` | Add both keys and derive the list from the schema so it cannot drift |

### P3 (editorial)

- **P3-9** R01 omits `prev_version_hash` from its field list (`P01:21` vs `:45`).
- **P3-10** After N1 the empty-combined-set clause is unreachable (`P03:22`, `:98`).
- **P3-11** R04 requires dual signatures while R09 admits a deferred PQ leg (`P13:24`, `:29`).
- **P3-12** Crash-recovery outcomes differ across R04, §4 and CN-E004 (`P12:22`, `:47`, `:56`).
- **P3-13** Verdict and exit code can disagree for `VALID_AT_DECISION_TIME` (`P14:25`, `:43`, `:90`).
- **P3-14** Session-bound lease vs the envelope-digest mismatch error `Q-E007` (`P09:38`, `:61`).
- **P3-15** Config-digest mismatch: "refuse to start" (R04) vs "deny" (NB-E004) (`P08:22`, `:70`).
- **P3-16** Undefined types: `Obligation`, `EvidenceRef`, and the bundle members `DelegationRoot`, `ValidationProfile`, `ToolClassification`, `LeasePolicy`, `ApprovalRoute`, `LifecycleRule` (`P11:40-41`, `P01:72-77`).
- **P3-17** The `T-P#-R##-N` test-ID convention is declared but never applied (`SPEC-00:23`, `SPEC-90:63`).
- **P3-18** "Digest below the configured floor" assumes an order on hashes (`P01:26`, `:29`, `:32`, `:130`).
- **P3-19** Hop permissions project to `(action, system)`, so effect confinement at a hop is only expressible via predicates or the stage ceiling (`P02:22`, `:61`, `P01:86`).

## What could not be checked without a shell

Byte-level diff of `SPEC.md` against the split files; execution of any conformance vector; `doctor` exit codes; receipt-size measurements; shipped verifier zero-network behavior; git attribution of each edit; machine-checked uniqueness of every test ID.
