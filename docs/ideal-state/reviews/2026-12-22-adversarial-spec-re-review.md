# Adversarial re-review: ideal-state specification after fixes

**Date:** 2026-12-22
**Artifact:** split spec files `specs/P01…P21`, `SPEC-00-CONVENTIONS.md`, `SPEC-90-CLOSING.md` (post-fix).
**Prior review:** `reviews/2026-12-22-adversarial-spec-review.md` (22 findings).
**Verdict:** **PARTIAL** - no P0; all 22 prior findings addressed; one new P1 and two new P2s from the fixes.

## Prior findings

All 22 verified FIXED in the revised text (not taken from the fixer's table):

1. P1/P2 tuple grants: fixed (`P01:21,49,83`, `P02:20,113`, negative controls present).
2. Receipt exception list: fixed (`P13:19,66`, `P11:27`, `P04:73`).
3. Hook-absent path: fixed (`P08:23,71`).
4. Shadow vs execution: fixed (`P11:28`, `P08:24`, `SPEC-90:13`).
5. Empty predicate set: fixed in the text, but produces new finding N1.
6. `pending_pq`: fixed (`P13:27,50,60`).
7. Label drift: fixed (`P17:85`, `P19:84`, `P06:83`, all `partial`).
8. UNVERIFIED exit code: fixed (`P14:25,43,50`).
9. `VALID_AT_DECISION_TIME`: fixed (`P14:24,43`, `P04:26`).
10. Undefined schema types: fixed (`SPEC-00:88`, `P01:84-91`, `P02:59-63`).
11. Stage vs effect class: fixed (`P11:50`, `P16:22,44-46`).
12. G1-G4 ladder: fixed (`P08:46-55`, `SPEC-90:28`).
13. Lease vs consumption: fixed (`P09:20,75`, `P12:19,75`).
14. P17-R07 label: fixed (`P17:86`).
15. Partial labels from outside the ledger: fixed (`P05:86`, `P19:89`).
16. P1-R06 atomicity: fixed (`P01:24`, `P13:21`, `SPEC-90:24`).
17. Reason-code catalog: fixed (`P11:42-47`).
18. `indeterminate` persisted: fixed (`P11:35-36`).
19. Reserved-key lists: fixed (`P05:37`, `P10:44-47`).
20. SHOULD vectors: fixed (`P02:122`, `P03:104`, `P06:73`, `P09:84`).
21. Duplicate IDs: fixed (`SPEC-90:65-75` canonical-owner table).
22. Typo: fixed (`specs/P20`).

Counts independently recomputed: 207 = 190 MUST + 17 SHOULD + 0 MAY; per-point counts match the pre-fix table; IDs sequential per point.

## New findings

1. **[P1] Empty-set deny makes a predicate-free allow impossible.**
   `P03:20` says an empty predicate set denies, but `P01:154` has a bare grant `(read, get, prod-db)` evaluating to allow, and `P11:20` treats permission match as separate from predicate combination. A bare `Grant` has no predicate field (`P01:83`), so every unconstrained allow would be denied.
   Smallest fix: state in P3-R02 that the permission match is one element of the combined set, so empty-set deny applies only when no permission matched (recommended), or require every allow to carry at least one predicate and change P1's positive vector.

2. **[P2] Shared schema types diverge across points.**
   `Lease` at `P04:42-44` (no `binding`) vs `P09:36` (`binding`, and `P09:46` says a lease without one is invalid); `Approval` at `P05:33-34` vs `ApprovalDecision` at `P07:37-40`; principal ref `P01:44` vs `P05:30`.
   Smallest fix: define each shared type once and cross-reference.

3. **[P2] P5-R06 `shipped` with a target sub-clause.**
   `P05:91` says OIDC operator identity ships but the approver-assertion extension is target.
   Smallest fix: relabel `partial` or split the extension into its own target row.

4. **[P3] Spec still says v1.0 after MUST text changed** (`SPEC-00:5` vs `:112`). Bump or mark pre-release.

5. **[P3] `SPEC-90:34` says counts are from "this document"**; they now live in `specs/`. Reword.

6. **[P3] Read-without-receipt condition differs in its two homes** (`P13:19` vs `P13:28`). Align.

7. **[P3] P1-R03 catch-all exception has no schema field** (`P01:21` vs `P01:48-53`). Add the field or drop the exception.

## Could not check without a shell

Claims gate; byte-level diff of `SPEC.md` against the split files; `doctor` exit behavior; receipt-size claim; conformance vectors; git history.
