# Adversarial review: ideal-state specification

**Date:** 2026-12-22
**Artifact:** `docs/ideal-state/SPEC.md` (2,615 lines, 207 requirements: 190 MUST, 17 SHOULD) and its split copies in `specs/`.
**Brief:** `docs/ideal-state/SPEC-BRIEF.md`.
**Verdict:** **BLOCKED** - no P0, but seven P1 findings must be resolved before normative sign-off.
**Counts:** 7 P1, 12 P2, 3 P3.

## Criteria adopted

The reviewer adopted the parent-supplied criteria with three corrections:
- (b) a deliberate tightening of the design is legitimate when the conflict is recorded and resolved.
- (a) SHOULDs also need vectors, since the brief says "per requirement".
- (g) also requires that no schema type is referenced but undefined.

## P1 findings (must fix)

1. **Mandate allow-block cannot express the exact (action, system) pairs P2 requires, and its combination rule is never stated.**
   Evidence: `specs/P01-mandate-object.md:46-48` (`allow` = `systems` + `effect_classes`, no action), `:19` (P1-R03 decides per effect class); `specs/P02-attenuation.md:18` (P2-R02 exact pairs, "never ... combined independently anywhere in the chain"), `:47`, `:120` ("the implicit Cartesian product of action × system" was the corrected design bug); `points/P01-mandate-object.md:29-30` vs `points/P02-attenuation.md:30-31`.
   Why: the root authority object cannot produce the pair the attenuation proof and the historical-bug control depend on; an implementer combining systems × effect classes recreates exactly the widening bug P2 exists to prevent.
   Smallest fix: make `allow` a list of exact `(effect, action, system)` permissions, or add `actions` and state that the three lists match as one tuple, never pairwise; add a mandate-level vector where `(read, prod-db)` + `(delete, staging)` never yields `(delete, prod-db)`.

2. **Signer-down is an unreceipted path, and the receipt rules contradict each other about it.**
   Evidence: `specs/P11-decision-semantics.md:25` (P11-R09: every verdict receipted, no exception); `specs/P13-receipt.md:17` (P13-R01: "only exception" signer-down), `:26` (P13-R10 adds a second exception: reads without receipts), `:64` (RC-E001: "no receipt can be minted - stated gap", no deny); `specs/P04-authority-lifecycle.md:71` (LC-E004: "decision is not silently allowed").
   Why: nothing says a consequential action is denied when no receipt can be minted; "not silently allowed" is compatible with "allowed loudly", leaving an effect with no decision record - the core I6/I7 failure.
   Smallest fix: state "when no receipt can be minted, consequential actions MUST be denied (reads per explicit policy); an unsigned record MAY be queued and signed on recovery", and let P11-R09/P13-R01 cite one exception list.

3. **An error-taxonomy row maps to the effect proceeding.**
   Evidence: `specs/P08-one-path.md:58` (NB-E005 hook binary absent: "harness proceeds under its own permissions - stated gap; the path is UNCOVERED").
   Why: it records a call-time fail-open; marking the path UNCOVERED afterwards does not stop the effect, and criterion (e) says no error maps to allow.
   Smallest fix: require `doctor`/install to refuse an enabled consequential tool whose hook binary is missing, and make the wrapper exit non-zero; if the harness truly cannot be controlled, record it as an accepted security gap with an owner, not as a mapping.

4. **P11-R10 ("only allow permits execution") contradicts shadow execution of would-deny actions.**
   Evidence: `specs/P11-decision-semantics.md:26`, `:48` ("shadow verdicts ... can never be persisted as allow in enforce mode"); `specs/P08-one-path.md:22` (P8-R06 advisory shadow); `specs/P17-activation-dx.md:20` (P17-R04); `00-FRAME.md:111` (C1: shadow may execute reversible effects); `SPEC-90-CLOSING.md:11` (C1 names P8/P17 only).
   Why: an implementation that follows P8-R06 to forward a would-deny action violates an unqualified MUST; the conflict register does not cover P11-R10.
   Smallest fix: scope P11-R10 to enforce mode and require a shadow receipt recording the advisory verdict plus the trial authority, or forbid shadow forwarding.

5. **P3-R02's combination rule and its own negative control disagree on the empty predicate set.**
   Evidence: `specs/P03-predicates-budgets.md:18` ("all True ⇒ allow"), `:94` ("empty-predicate-set case that must deny"); `points/P03-predicates-budgets.md:22` has the same rule with no empty-set clause.
   Why: an empty set vacuously satisfies "all True", so the rule allows while the vector demands deny; the choice changes whether a predicate-free mandate can ever allow.
   Smallest fix: state the empty-set result explicitly in the rule, or delete the vector.

6. **`pending_pq` is declared both an outcome and "not an outcome".**
   Evidence: `specs/P13-receipt.md:48` (outcome enum includes `pending_pq`), `:58` ("`pending_pq` is a signature state, not an outcome: a receipt with `outcome=pending_pq`..."); `docs/LIMITATIONS.md:86` (shipped pipeline sets outcome `pending_pq`).
   Why: the schema and the rule disagree; P13-R09's outcome rules never cover it, so a verifier cannot tell how to treat it.
   Smallest fix: keep it as an outcome (as shipped) and delete the sentence, or remove it from the enum and add a separate `signature_state` field; update R09 either way.

7. **P17-R06 is `shipped` while its own source says half is `target`; the same rule is `partial` elsewhere.**
   Evidence: `specs/P17-activation-dx.md:22`, `:83` ("Dev attestor rejection is target (P6-R01)"); `specs/P06-attested-identity.md:80` (P6-R01 target); `specs/P19-broker-security.md:82` (P19-R01 partial); `docs/LIMITATIONS.md:19` (only `*DevSigner` rejection is shipped).
   Why: a caveat inside a done claim means the row is not done; three points label one rule three ways.
   Smallest fix: label `partial` in P17 and P19, keep one canonical requirement, cross-reference.

## P2 findings (should fix)

8. `UNVERIFIED` has no exit code (`specs/P14-offline-verification.md:23`, `:25`, `:42`). Fix: assign a code (e.g. 2) and state "UNVERIFIED never exits 0".
9. `VALID_AT_DECISION_TIME` has no representation in P14's report; "refused" is ambiguous against P4-R08 (`specs/P04-authority-lifecycle.md:24`; `specs/P14-offline-verification.md:22`, `:42`). Fix: add the label as a required CheckReport field/verdict and define "refused" as refusing the authority-now claim only.
10. Schema types referenced but never defined: `Signature`, `ApprovalObligation`, `BudgetRef`, `Clause`, `ApprovalRule`, `RegistryRef`, `Cap`, `Window`, `Permission` (`specs/P13-receipt.md:37`, `P01:51-56`, `P02:44-50`, `P04:50`, `P15:31`, `P16:38`, `P19:30`). Fix: define `Signature` in §0.7 or P13, define or delete the rest.
11. `side_effect` is required by P16-R04 but absent from P16-R02's closed effect-class set; used elsewhere as a stage (`specs/P16-discovery-classification.md:18`, `:20`, `:33`; `specs/P11-decision-semantics.md:22`). Fix: separate stage from effect class explicitly.
12. Grades G1-G4 are never normatively defined in P8, and the spec ladder differs from the design's (`specs/P08-one-path.md:18`; `SPEC-90-CLOSING.md:26`; `00-FRAME.md:139` vs P8-R01). Fix: add a normative G1-G4 table aligned with the coverage predicate.
13. Lease use vs per-action consumption unresolved (`specs/P09-credential-brokering.md:20`, `:34`; `specs/P12-concurrency-replay.md:17`, `:20`). Fix: every downstream effect under a lease is preceded by a fresh allow and consumption; a session lease never substitutes; release the token on lease failure.
14. P17-R07 labeled `shipped`, but the cited source says doctor reports and warns, not that it fails (`specs/P17-activation-dx.md:23`, `:84`; `docs/LIMITATIONS.md:276`, `:280`). Fix: cite a test proving non-zero exit, or relabel `partial`.
15. Two `partial` labels sourced outside the permitted today-ledger (`specs/P05-roles-identities.md:84` standards matrix; `specs/P19-broker-security.md:87` threat model; LIMITATIONS has neither). Fix: relabel `target` or add the evidence to LIMITATIONS/HLD §9.
16. P1-R06 is not atomic: it bundles two objects' rules (`specs/P01-mandate-object.md:22`; duplicated by P13-R03 and SC-2 `SPEC-90-CLOSING.md:22`). Fix: split the receipt clause out and cite P13-R03.
17. The reason-code catalog is "illustrative", not normative, while P11-R07 requires a versioned catalog and a test per code (`specs/P11-decision-semantics.md:23`, `:39`). Fix: publish it as normative, or define conformance as "the implementation's published catalog".
18. `indeterminate` appears as a persisted decision value while P11-R04 says it renders as deny (`specs/P11-decision-semantics.md:20`, `:32-33`). Fix: remove it from the persisted enum or state it is never persisted.
19. Reserved-key lists differ between P5 and P10 (`specs/P05-roles-identities.md:35` vs `specs/P10-canonical-envelope.md:42-44`). Fix: one normative list, cross-referenced.

## P3 findings (editorial)

20. Four SHOULDs have no §8 vector row: P2-R11, P3-R10, P6-R06, P9-R11. Fix: add rows or record why SHOULDs are exempt.
21. Rules duplicated under multiple IDs: dev signer/attestor (P6-R01, P8-R04, P17-R06, P19-R01); no-secret-in-agent (P8-R03, P9-R01); reserved keys (P5-R02, P8-R08, P10-R02); approval digest (P7-R02, P10-R08). Fix: one canonical ID per rule, cross-reference.
22. Typo: "princple" in `specs/P20-interoperability.md:81`.

## What the reviewer could not check

- Full byte-diff of `SPEC.md` against the split copies beyond the verified row sets and the P21/§S tail; P10-R10/R11 rows were beyond a truncated grep.
- Whether `doctor` actually exits non-zero (needs execution).
- The 6.1-6.4 KB receipt size claim was not re-measured.
- Point-level invariants of the 17 design points it did not open.

## Next step

Fix in place under the step protocol (one point at a time), starting with the P1s, then re-run this review.
