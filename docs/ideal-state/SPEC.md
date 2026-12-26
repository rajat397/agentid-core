# Agentid ideal state: the normative specification

**Status:** Spec v1.0 (normative), 2026-12-22. Derived from the ideal-state design (`DESIGN.md` and the canonical per-point files `points/P01…P21`), `VISION.md`, `SPEC-BRIEF.md`, `docs/LIMITATIONS.md`, `docs/authority-broker/MANIFESTO.md`, and the agent-identity standards matrix and threat model.
**Authority:** normative contract for any conforming agentid implementation. It is not a summary of the design; where the design is ambiguous or contradictory, the conflict is recorded and resolved here (see §S.1; inherited conflicts are cited inline as C1-C5).
**Companions:** `SPEC-BRIEF.md` (template), `00-FRAME.md` (design frame, invariants as rules, conflict register C1-C5), `90-CLOSING.md` (coverage ledger, ADR register A1-A8, open questions).
**Does not claim:** any capability not labeled `shipped` here. This document changes no code. Today labels are sourced only from `docs/LIMITATIONS.md` or the HLD §9 today ledger; everything else is `target`.

---

# §0. Conventions

## 0.1 Normative language

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY, and OPTIONAL are to be interpreted as described in RFC 2119 and RFC 8174, and only when they appear in all capitals. Lower-case "must" in prose is descriptive.

A requirement phrased as MUST (or MUST NOT) is binding on a conforming implementation. A requirement phrased as SHOULD is binding unless the implementation documents a reason to deviate. A requirement phrased as MAY grants an option; an implementation chooses one behavior and documents it.

## 0.2 Requirement and test identifiers

- Requirement IDs have the form `P#-R##` (e.g. `P8-R03`), numbered per point. IDs are permanent: a withdrawn requirement keeps its ID and is marked `WITHDRAWN` with the reason; IDs are never reused or renumbered.
- Every requirement row carries a test ID of the form `T-P#-R##` (positive vector) and `T-P#-R##-N` (negative control). Adversarial cases are `T-P#-R##-A`.
- A MUST without at least one positive test and one negative control is a wish and does not belong: such an item is moved to the point's open questions or deleted.
- The negative control is the test that must FAIL against a plausible wrong implementation (e.g. the historical action-list × system-list intersection bug). A suite that passes against the mutated implementation proves nothing.

## 0.3 Invariants I1-I7

Every requirement maps to exactly one primary invariant:

| ID | Invariant | One-line rule | Source |
|---|---|---|---|
| **I1** | Non-bypassability | No consequential effect without passing the decision point; coverage is claimed only for a proven coverage set. | VISION §0 |
| **I2** | Attenuation only | Authority narrows along delegation and configuration lineage, never widens. | VISION §0 |
| **I3** | External judgment | The decision runs outside the trust domain of the thing decided about; the agent cannot read or write the gate's config, keys or binary. | VISION §0 |
| **I4** | Bound consent | Human approval binds the exact action (envelope digest + mandate chain head), not a description. | VISION §0 |
| **I5** | Custody | Credentials that cause the effect never enter the agent process; a lease exists only after an allow. | VISION §0 |
| **I6** | Portable proof | Evidence verifies from artifacts alone, offline, without trusting the producer; the verifier reports what it did not check. | VISION §0 |
| **I7** | Fail-closed honesty | Default deny; indeterminate denies; unknown consequential capability gets approval or denial, never allow; public claims never exceed proven behavior. | VISION §0 |

*Spec note:* VISION §0 says "six invariants" but enumerates seven (I1-I7). This spec treats the enumeration as normative: there are seven, labeled I1-I7. The MANIFESTO's six must-haves map onto them: credential custody = I5; external enforcement = I1 + I3; per-action mandate = I2; bound approval = I4; portable evidence = I6; fail-closed defaults = I7.

## 0.4 Today/target labels

| Label | Meaning | Sourcing rule |
|---|---|---|
| `shipped` | Implemented and exercised in agentid-core today. | Must be stated in `docs/LIMITATIONS.md` (or HLD §9 where LIMITATIONS is silent). |
| `partial` | A mechanism exists but does not cover the full requirement. | Same; the gap must be named in LIMITATIONS. |
| `target` | Designed here, not shipped. | Default when no today source exists. |

Never optimistic: a `partial` never reads as `shipped`; a pending state never reads as complete. Where LIMITATIONS and the HLD disagree, LIMITATIONS wins and the disagreement is recorded (§S.1). A requirement may carry different labels for different sub-clauses; §10 of each point lists them per requirement ID.

## 0.5 Design references

The "Design" column in requirement tables uses `DESIGN §X P# §n`, referring to `docs/ideal-state/DESIGN.md` part (B: authority P1-P4, C: actors P5-P7, D: enforcement P8-P12, E: evidence P13-P15, F: operating P16-P21), point, and section n (1-10). The per-point file `points/P##-*.md` is the canonical projection of the same content; the mapping is stable because the point files mirror DESIGN's structure.

## 0.6 Terminology

| Term | Definition |
|---|---|
| **Mandate** | The signed, versioned, human-readable statement of a principal's intent for one agent. The only source of authority policy (P1). |
| **Mandate bundle** | The deterministic compiled output of a mandate: delegations, profile, classifications, lease policies, approval routes, lifecycle rules, with a provenance index. |
| **Envelope** | The canonical typed representation of one exact action (actor, tool, arguments, resource, context) that the decision is made on and the execution is checked against (P10). |
| **Decision point / gate** | The component, outside the agent's trust domain, that evaluates an envelope against a mandate and returns a verdict. |
| **Broker** | The decision point plus credential custody: it holds downstream credentials and executes or leases only after an allow (P9). |
| **Receipt** | The signed, hash-chained decision record for one verdict (P13). |
| **Coverage set** | The declared set of paths/effects over which non-bypassability is claimed, with a proof grade G1-G4 (P8). |
| **Projection** | A compiled, narrowing per-harness artifact derived from a mandate, carrying the mandate digest and a provenance index (P1, conflict C4). |
| **Principal** | The human or organization authority originates from. |
| **Agent** | The workload acting; its identity is attested, not declared (P6). |
| **Approver** | A human authorized to approve a class of action; a signed approval proves a key signed, a trusted approver additionally requires a registry check (P7). |
| **Attestation** | Evidence about the agent workload's identity and integrity, verified at decision time (P6). |
| **Status list** | A signed, versioned revocation artifact consulted within a declared max-age (P4). |
| **Anchor** | An external timestamp over a chain head or artifact digest; optional strengthening, never required for offline verification (P14, P15). |
| **Evidence bundle** | The portable artifact set (receipts, chain, mandate/delegation material, verifier inputs) a third party verifies offline (P14). |
| **Verifier** | The program that checks a bundle and re-derives the verdict, reporting exactly what it did not check. |
| **Fail-closed** | On error, ambiguity or unavailability, the outcome is deny or an approval request, never allow. |
| **Indeterminate** | A three-valued evaluation result meaning "cannot decide"; it always denies a consequential action (P3). |
| **Unknown** | A receipt/downstream outcome meaning the effect may or may not have happened; it is a reconciliation state, never a success (P12, P13). |
| **Consequential** | An effect that changes state beyond the agent's own scratch space: write, spend, deploy, delete, export, privilege (P16). |
| **Irreversible effect class** | spend, delete, deploy, privilege, export - never shadowed (conflict C1, P17). |

## 0.7 Notation and encodings

- Time: RFC 3339 in UTC, seconds precision minimum; a naive or non-UTC time is invalid in a signed field.
- Money: integer minor units with an explicit currency unit (e.g. `USD-minor`); floating point is never used for money.
- Digests: SHA-256, lowercase hex, prefixed by object kind (`rcp_`, `env_`, `md_`, `bdl_`).
- Signatures: ES256 (P-256) primary, ML-DSA-65 post-quantum leg; a receipt declaring a pending PQ leg is never plain valid (P13).
- Canonicalization: RFC 8785 JSON Canonicalization Scheme for JSON objects unless a point states a stricter typed serialization (P10).
- Field names in schemas are normative; field ordering is not (canonicalization sorts).

## 0.8 Conformance profiles

Conformance is claimed per point and per level:

- `agentid-conformance/P#/v1-core`: all MUST requirements of that point pass.
- `agentid-conformance/P#/v1-full`: all MUST and SHOULD requirements of that point pass.

An implementation MUST NOT claim a point's conformance without publishing: the spec version, the point, the level, the test evidence per requirement ID, and the today/target labels for anything it does not implement. Claiming `full` while skipping a SHOULD without a documented deviation is a false claim.

## 0.9 Precedence

1. `docs/LIMITATIONS.md` for every "today" statement.
2. This specification for normative behavior.
3. `DESIGN.md` / point files for design intent.
4. The HLD (`docs/architecture/ideal-state-design.md`) for earlier design detail.

A conflict between 2 and 3/4 is resolved in §S.1 and inline. A conflict between 1 and anything is resolved in favor of 1.

## 0.10 Versioning of this specification

The spec is versioned `MAJOR.MINOR`. Adding a requirement, changing a MUST, or changing a data-model field is a MAJOR change; editorial clarification and new test vectors are MINOR. Requirement IDs are permanent across versions. An implementation claims conformance against one exact spec version and MUST re-claim after a MAJOR change. Deprecated requirements are marked `DEPRECATED` (still binding for one MAJOR) before withdrawal.

## 0.11 Scope of the whole spec

In scope: the authority broker as a normative product: mandate and delegation, actors, enforcement, evidence, and operations. Out of scope: the commercial operator layer's internals (it consumes the same contracts), any hosted service required for verification (forbidden by I6), model behavior, prompt-injection prevention (bounded impact only), and multi-org federation (single trust domain).

---

# P1. The mandate is one signed, readable object

**Impact:** core. **Invariants touched:** I2, I3, I7.

## P1.1 Scope and conformance target

This point governs the mandate object: its schema, signing, deterministic compilation into a bundle, version chaining, widening control, projection lineage, and the gate's consumption rules. It does not govern how the gate evaluates individual actions (P10/P11), how mandates are approved by humans (P7), or the storage of evidence (P15).

Conformers: the **mandate compiler** (`agentid mandate`/`compile` tooling), the **gate/broker** that loads and pins a bundle, and the **projection generator** (pack build). An implementation may conform to P1 without P14; it may not claim the overall authority-broker profile without P1.

## P1.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P1-R01 | MUST | A mandate MUST validate against the versioned schema `agentid-mandate/v1` and carry every required field: `schema_version`, `id`, `version`, `principal`, `agent_id`, `environment`, `purpose`, `allow`, `deny`, `require_approval`, `data_classes`, `session_scope`, `approver_registry`, `expires_at`, `recertify_every`, `evidence_retention`, `provenance`. A missing required field is a validation error, never a default. | I7 | T-P1-R01 | §B P1 §3 |
| P1-R02 | MUST | A mandate without `expires_at` MUST be a compile error, never a warning and never an open-ended default. | I7 | T-P1-R02 | §B P1 §4 |
| P1-R03 | MUST | An effect class not listed in `allow` and not explicitly routed by `require_approval` MUST be denied at evaluation. An effect class unknown to the schema MUST be a compile error unless the mandate carries an explicit catch-all rule routing unknown effect classes to approval. No unstated default allow exists. | I7 | T-P1-R03 | §B P1 §4 |
| P1-R04 | MUST | Every enforced element of the compiled bundle MUST carry a provenance pointer into a mandate clause, and compilation MUST fail if any enforced field is orphaned (no pointer). | I2 | T-P1-R04 | §B P1 §4 |
| P1-R05 | MUST | Compilation MUST be deterministic: the same mandate plus the same registry version set produces the identical bundle digest, independent of map iteration order; a semantically different mandate produces a different digest. | I6 | T-P1-R05 | §B P1 §3 |
| P1-R06 | MUST | The gate MUST reject an unsigned bundle, a bundle whose signature does not verify against a trusted key, and a bundle digest below the configured floor. Bundle signatures and `issued_at` MUST be excluded from the bundle digest; receipt `issued_at` MUST be included in the receipt body digest. | I3 | T-P1-R06 | §B P1 §3 |
| P1-R07 | MUST | A change that widens compiled authority MUST require two distinct signatures: the mandate owner and a security approver. Requester equal to approver MUST be a compile error, and a widening without both signatures MUST NOT install. | I2 | T-P1-R07 | §B P1 §4 |
| P1-R08 | MUST | Mandate versions MUST chain by `prev_version_hash`; a version that does not verify against its predecessor MUST be rejected. | I6 | T-P1-R08 | §B P1 §4 |
| P1-R09 | MUST | Every per-harness projection MUST be a subset of the mandate it was compiled from, MUST carry that mandate's digest and provenance index, and the gate MUST check the embedded mandate digest against its configured floor before use. | I2 | T-P1-R09 | §B P1 §4, §A.5 C4 |
| P1-R10 | MUST | A generated (non-authored) draft MUST NOT propose approver identities, credentials, downstream endpoints, or trust anchors, and compilation MUST reject a draft that does. The `provenance` label (`authored`/`generated`/`imported`/`incident-derived`) MUST survive into the signed version. | I3 | T-P1-R10 | §B P1 §6 |
| P1-R11 | MUST | The approver registry reference MUST be pinned by digest in the signed bundle; a registry change without a corresponding mandate change MUST be rejected. | I3 | T-P1-R11 | §B P1 §6 |
| P1-R12 | MUST | The gate MUST fail closed (deny consequential with a receipt) when the bundle is unavailable, when the pinned digest mismatches, or when the bundle is stale beyond its declared TTL. Within TTL it MAY decide on the last-good signed bundle and MUST expose a staleness metric. | I7 | T-P1-R12 | §B P1 §5 |
| P1-R13 | SHOULD | A mandate change SHOULD produce an artifact diff plus a shadow verdict delta over a receipt window before promotion, and the promotion record SHOULD reference both. Shadow on irreversible effect classes is forbidden (P17, conflict C1). | I1 | T-P1-R13 | §B P1 §2 |
| P1-R14 | MUST | The legacy three-artifact configuration (delegation JSONL, profile, tool mappings) MUST be an import input only; after import the generated mandate is the source and the artifacts are generated outputs that MUST NOT be edited as sources. | I2 | T-P1-R14 | §B P1 §2, §A.5 C4 |

## P1.3 Data model

The mandate is a typed record; the fields below are normative.

```text
Mandate (agentid-mandate/v1)
  schema_version      string   REQUIRED  exactly "agentid-mandate/v1"
  id                  string   REQUIRED  stable id, unique per agent
  version             uint     REQUIRED  monotonically increasing
  prev_version_hash   digest   REQUIRED  except version 1; empty means no predecessor
  principal           Ref      REQUIRED  {kind: org|human, issuer, subject} - OIDC-verifiable reference; never a raw email
  agent_id            string   REQUIRED  attested agent identity reference (P6)
  environment         string   REQUIRED  "production" | "staging" | ... ; "production" is exact-match
  purpose             string   REQUIRED  human-readable, non-empty
  allow               AllowBlock REQUIRED
    systems           []string   REQUIRED  named downstream systems
    effect_classes    []enum     REQUIRED  read|write|spend|deploy|delete|export|privilege
    caps              []Cap      OPTIONAL  {key, amount, unit}
    windows           []Window   OPTIONAL  {from, until, tz: UTC only}
  deny                []Clause   REQUIRED (may be empty)  explicit prohibitions, deny-overrides
  require_approval    []ApprovalRule REQUIRED (may be empty)  {effect|amount_above|system -> approver_role, dual}
  data_classes        []string   REQUIRED  may be empty; values from the deployment's class registry
  session_scope       string     REQUIRED  one of per_call|session|task, with a max lifetime
  break_glass         BreakGlassRule OPTIONAL  {role, dual, review_required: true}
  approver_registry   RegistryRef REQUIRED {id, version, digest}
  expires_at          time       REQUIRED  RFC3339 UTC
  recertify_every     duration   REQUIRED  > 0
  evidence_retention  duration   REQUIRED  >= 0
  provenance          enum       REQUIRED  authored|generated|imported|incident-derived
```

```text
MandateBundle
  mandate_digest      digest    REQUIRED
  compiler_version    string    REQUIRED
  registry_digests    map       REQUIRED
  delegations         []DelegationRoot
  profile             ValidationProfile
  classifications     []ToolClassification
  lease_policies      []LeasePolicy
  approval_routes     []ApprovalRoute
  lifecycle_rules     []LifecycleRule
  provenance_index    map       REQUIRED  artifact JSON pointer -> mandate JSON pointer
  issued_at           time      REQUIRED  EXCLUDED from bundle digest
  signatures          []Signature REQUIRED EXCLUDED from bundle digest
```

`agentid-mandate/v2` is reserved for a breaking field change; readers MUST reject an unknown `schema_version` rather than best-effort parse it. Unknown fields in v1 MUST be rejected (strict decoding), not ignored.

## P1.4 State machines

The mandate installation lifecycle. Any transition not listed MUST be rejected (fail closed).

| State | Event | Guard | Next |
|---|---|---|---|
| `draft` | validate | schema + required fields pass | `validated` |
| `validated` | sign | signing key trusted; no self-approval | `signed` |
| `signed` | compile | determinism check; provenance complete | `compiled` |
| `compiled` | simulate | receipt window available; shadow forbidden on irreversible | `simulated` |
| `simulated` | approve | widening ⇒ two distinct approver signatures; else owner signature | `approved` |
| `approved` | install | gate floor check; digest ≥ floor; previous bundle retained | `active` |
| `active` | supersede | new version approved and installed | `superseded` |
| `active` | revoke | signed revocation or kill switch (P4) | `revoked` (terminal for that version) |
| `active` | expire | now > `expires_at` | `expired` (terminal for that version) |
| `active` | recertification due | now > last_recertified + `recertify_every` | `active` but `recert_due=true`; consequential calls require re-approval per policy |

`revoked`/`expired` mandate versions never return to `active`; reinstatement is a new version with a higher `version` and a valid chain.

## P1.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `MD-E001` | unparseable or schema-invalid mandate | compile error; terminal for this version |
| `MD-E002` | missing `expires_at` | compile error; terminal |
| `MD-E003` | unknown effect class not routed to approval | compile error; terminal |
| `MD-E004` | untrusted or missing bundle signature | gate denies consequential, receipted; no retry |
| `MD-E005` | bundle digest below configured floor | gate denies; receipt names floor and digest |
| `MD-E006` | widening without two distinct signatures | approval rejected; not installed |
| `MD-E007` | requester equals approver on a widening | compile error |
| `MD-E008` | orphaned artifact field (no provenance pointer) | compile error |
| `MD-E009` | version chain break (`prev_version_hash` mismatch) | version rejected |
| `MD-E010` | projection not a subset, or mandate digest mismatch | projection rejected; gate denies |
| `MD-E011` | generated draft proposes identity/credential/endpoint | compile error |
| `MD-E012` | approver registry digest mismatch | gate denies |
| `MD-E013` | bundle stale beyond TTL | gate denies consequential (receipt) |
| `MD-E014` | bundle unavailable | gate denies consequential (receipt) |

No error maps to allow. Retryable: none at the gate for E004/E005/E010/E012-E014 (operator action required); compile errors are terminal for that version and retryable only as a new version.

## P1.6 Security considerations

Mitigated: agent rewrites its mandate (mandate repo outside the agent trust domain; gate trusts only signed digest-pinned bundles; gate config integrity is P8); prompt-injected draft (generated label survives signing; drafts propose policy only); approver-registry tampering (digest pinned); self-approval (compile error); insider widening (dual control + version chain audit trail); rollback to a known-bad bundle (floor advances only by signed exception naming the safe bundle).

Not mitigated by P1: a compromised signing key (P19 key custody), a compromised gate host (P8 grades), an approver who is malicious but authorized (P7 roles), and a principal who intentionally grants broad authority (recorded, not prevented).

## P1.7 Privacy considerations

The mandate MUST hold references, not secrets: registry ids and credential *names*, never credential values or credential-bearing URLs. The mandate MAY reveal operational structure (systems, effect classes, approval thresholds) and is therefore customer-confidential, stored in the customer's version control. Receipts referencing a mandate store digests and references, never raw mandate content (P13). Approver identities are references (issuer+subject), not email addresses.

## P1.8 Test vectors

| Req | Positive | Negative control (must fail the wrong implementation) | Adversarial |
|---|---|---|---|
| R01 | Full valid v1 mandate validates. | Removing `expires_at` or `principal` is rejected, never defaulted. | Extra unknown field `allow_all: true` is rejected by strict decoding. |
| R02 | Mandate with expiry compiles. | Mandate with no expiry fails compile (not a warning). | Expiry in the past compiles but the gate denies on use. |
| R03 | Unlisted effect denied at evaluation; unknown class routed to approval compiles. | An unlisted effect that evaluates to allow fails the test. | A typo'd effect class (`spedn`) is a compile error, not a silent deny-by-default that pretends the rule exists. |
| R04 | Provenance index covers 100% of enforced fields. | A bundle field with no pointer fails compile. | A pointer to a non-existent mandate clause fails compile. |
| R05 | Two compiles with shuffled maps are byte-identical after canonicalization. | A compiler that iterates maps unsorted produces different digests and fails. | A one-character semantic change produces a different digest. |
| R06 | Signed bundle with trusted key loads. | Unsigned bundle, wrong-key signature, and sub-floor digest each are rejected. | Reordering `signatures` does not change the bundle digest; changing `issued_at` does not change it; changing a receipt's `issued_at` does change the receipt digest. |
| R07 | Widening with owner+security signatures installs. | Same person signing twice is rejected; single signature is rejected. | Requester identity equal to approver is a compile error even with two keys. |
| R08 | Chained versions verify. | A rewritten v2 (prev hash mismatch) is rejected. | Deleting v2 and installing v3 fails chain verification. |
| R09 | Narrowing projection with embedded digest applies. | A projection granting one extra action is refused at build; a projection with a stale mandate digest is refused at the gate. | A projection that is a superset only through a duplicated tool name is refused. |
| R10 | Authored mandate signs with provenance `authored`. | A generated draft naming an approver identity is rejected. | A generated draft that is relabeled `authored` after generation fails because the label is inside the signed body. |
| R11 | Registry digest matching the pinned value loads. | Registry rotated without mandate change is rejected. | An attacker substituting a same-named registry id with a different digest is rejected. |
| R12 | Unavailable bundle ⇒ deny with receipt; stale-within-TTL ⇒ decide + staleness metric. | A gate that allows when the bundle is missing fails. | A stale bundle past TTL that still allows fails; the receipt names the staleness. |
| R13 | Widening change with shadow delta promotes. | Promotion without a shadow window on reversible effects is refused per policy. | Shadow on a spend/delete/deploy class is refused (P17). |
| R14 | Imported legacy config compiles to a mandate with `provenance: imported`. | Editing the generated artifacts as sources is rejected at the next compile (regenerated). | A second import that silently drops a legacy deny rule is rejected (deny rules imported exhaustively). |

Every negative control is run against a deliberately mutated implementation (e.g. a compiler that defaults missing expiry, an attenuator that intersects lists separately) and must fail there before it counts as a control.

## P1.9 Conformance profile

`agentid-conformance/P1/v1-core` requires P1-R01..R12 and R14 (MUSTs). `v1-full` adds P1-R13. A third-party compiler may claim P1 conformance only with published vectors per requirement ID and a stated `today` label for anything it does not implement. It may not claim "authority broker" (category) from P1 alone; the category requires P8, P9, P13 and P14 at minimum.

## P1.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P1-R01 | `partial` | `compile` accepts a JSON/YAML-subset mandate + tools registry (LIMITATIONS "Mandate compiler MVP"); the full v1 field set is not enforced today. |
| P1-R02 | `target` | Missing expiry as a compile error is not recorded as shipped. |
| P1-R03 | `partial` | Deny-listed/out-of-scope tools compile with warnings and deny at runtime (LIMITATIONS "Mandate compiler MVP"); unknown-class-as-compile-error is target. |
| P1-R04 | `target` | No provenance index today (LIMITATIONS "Mandate pack": receipts do not yet carry the pack digest; no index recorded). |
| P1-R05 | `partial` | A deterministic bundle digest exists (LIMITATIONS "Mandate compiler MVP"); golden-vector determinism across all inputs is not evidenced. |
| P1-R06 | `partial` | `compile --require-signed --trusted-signer` verifies kid+signature (LIMITATIONS "Mandate signing"); a configured floor at the gate is target. KMS-backed signing is target. |
| P1-R07 | `target` | Widening dual-sign is designed but not enforced end to end (point file §9). |
| P1-R08 | `target` | Version chaining `prev_version_hash` is not recorded as shipped. |
| P1-R09 | `partial` | `pack build|verify|apply` checks projections narrow at build time (LIMITATIONS "Mandate pack", v0.4.0); the gate checking the embedded mandate digest against a floor is target; the profile stage allowlist is not projected. |
| P1-R10 | `target` | Generated-draft identity rejection is not recorded as shipped; doctor drafts placeholders today. |
| P1-R11 | `target` | Registry pinning is not recorded as shipped. |
| P1-R12 | `partial` | Policy-unavailable fail-closed is shipped (LIMITATIONS F1/D2 framing; control-plane client: past MaxAge a fetch failure is policy-unavailable and the gate must deny). Bundle TTL at the gate is not shipped ("no 15m bundle TTL" correction, LIMITATIONS 2026-12-12 design-agent pass). |
| P1-R13 | `partial` | `receipts simulate` replays a receipt sink against a draft mandate (LIMITATIONS "Mandate simulation"); shadow per-surface and promotion gating remain target/operator-side. |
| P1-R14 | `target` | Legacy three-file config remains in use for wrapper config; import-only policy is target. |

Nothing above is `shipped` in full. The strongest today claims are the compiler, signing with dev-file keys, and pack build/verify/apply, all `partial` against these requirements.

## P1.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | One mandate file per agent, or a repo with includes? | Mandate/compiler | First fleet with more than 10 agents. |
| 2 | Is natural-language → draft generation part of the deterministic core or an operator tool? | Product | Decision needed before any draft generator ships; the core must stay deterministic either way. |
| 3 | First-class fleet root mandate, or per-agent mandates plus root budget keys? | Architecture | Budget-key design in P2/P12 (fleet predicates). |
| 4 | How is the approver registry governed and rotated? | Control-plane | Registry rotation ceremony design (roadmap C4). |

---

# P2. Delegation only narrows, provably

**Impact:** core. **Invariants touched:** I2.

## P2.1 Scope and conformance target

This point governs the delegation lattice: the attenuation function, the per-dimension narrowing rules, hierarchical budget accounting, and chain verification at use. It does not govern the signature format of a hop (P13), the identity of the actor at a hop (P5/P6), or the approval that a hop may require (P7).

Conformers: the **delegation issuer** (compiler and any agent that requests a child), the **gate** (verifies and evaluates chains), and the **budget store**.

## P2.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P2-R01 | MUST | A child delegation MUST be equal or narrower than its parent on every dimension, computed by one attenuation function (lattice meet) that is the only constructor of child constraints. | I2 | T-P2-R01 | §B P2 §4 |
| P2-R02 | MUST | Permissions MUST be sets of exact `(action, system)` pairs. Separate action lists and system lists MUST NOT be intersected or combined independently anywhere in the chain. | I2 | T-P2-R02 | §B P2 §3 |
| P2-R03 | MUST | Each dimension MUST narrow by its rule: `max`/`sum_max` child ≤ parent; `min` child ≥ parent; `eq` equal; `in` child set ⊆ parent set; `window` child interval ⊆ parent interval; `cosign_above` child threshold ≥ parent threshold; obligations child ⊇ parent; data classes child ⊆ parent; expiry child ≤ min(parent expiry, requested expiry); depth ≤ profile cap. | I2 | T-P2-R03 | §B P2 §3 |
| P2-R04 | MUST | A predicate kind with no registered attenuation rule MUST cause issuance to fail with `unknown_dimension`. It MUST NOT pass through unchecked. | I2 | T-P2-R04 | §B P2 §4 |
| P2-R05 | MUST | Consuming a child budget MUST reserve atomically on every ancestor budget key in one transaction, and total consumption under any subtree MUST NOT exceed the ancestor cap. | I2 | T-P2-R05 | §B P2 §3 |
| P2-R06 | MUST | A revoked or expired intermediate hop MUST invalidate the entire descendant chain at the next consequential call (status checked per hop). | I1 | T-P2-R06 | §B P2 §5 |
| P2-R07 | MUST | An unknown or malformed attribute at evaluation MUST yield indeterminate, and indeterminate MUST block a consequential action (never allow). | I7 | T-P2-R07 | §B P2 §4 |
| P2-R08 | MUST | A cycle in the parent graph MUST be rejected at issuance, and the depth cap MUST be enforced as a second bound. | I2 | T-P2-R08 | §B P2 §5 |
| P2-R09 | MUST | The gate MUST re-verify attenuation over the presented chain at use time; issuance-time attenuation alone is insufficient, and a chain that verifies signatures but exceeds an ancestor constraint MUST be denied. | I2 | T-P2-R09 | §B P2 §2 |
| P2-R10 | MUST | Numeric comparison MUST use typed minor-unit arithmetic with checked overflow; an overflow or unit mismatch yields indeterminate and denies. | I7 | T-P2-R10 | §B P2 §5 |
| P2-R11 | SHOULD | The attenuation suite SHOULD include property-based tests over generated mandates plus a mutation harness proving the suite catches separate-list intersection. | I2 | T-P2-R11 | §B P2 §7 |

## P2.3 Data model

```text
Delegation
  id            string REQUIRED
  subject       Ref    REQUIRED  the human/org authority originates from
  actor         Ref    REQUIRED  this hop's agent
  parent_id     string REQUIRED  empty only for a root
  depth         uint   REQUIRED  0 at root; ≤ profile cap (V1: 3)
  constraints   Constraints REQUIRED always present (an unbounded grant is rejected)
  issuer_kid    string REQUIRED
  status_ref    string REQUIRED  points at the status list covering this hop
  attestation   Attestation OPTIONAL
  issued_at     time REQUIRED
  expires_at    time REQUIRED
  signatures    []Signature REQUIRED (≥ 1 primary; PQ leg optional per P13)

Constraints
  permissions   []Permission  REQUIRED  exact (action, system) pairs
  predicates    []TypedPredicate OPTIONAL
  budgets       []BudgetRef   OPTIONAL  hierarchical keys + caps
  obligations   []ApprovalObligation OPTIONAL
  data_classes  []string      OPTIONAL
```

Attenuation signature: `Attenuate(parent Constraints, child Constraints) (Constraints, error)` - lattice meet; any unknown dimension is an error. Budget keys are path-structured (`org/team/agent/session`); a reservation token is single-use and bound to the envelope digest.

## P2.4 State machines

Chain state at use time:

| State | Condition | Consequential outcome |
|---|---|---|
| `valid` | every hop signature verifies, every hop status fresh and not revoked, attenuation holds | proceed to policy evaluation |
| `attenuation_violation` | any hop exceeds its parent | deny (`AT-E001`) |
| `revoked` | any hop revoked | deny (`AT-E006`) |
| `expired` | any hop past `expires_at` | deny (`AT-E007`) |
| `unverifiable` | parent missing/corrupt, cycle, depth exceeded, status unavailable | deny (fail closed) |

Any hop in a non-`valid` state makes the chain non-`valid`. There is no partial chain and no "skip the bad hop". Budget reservation state: `reserved` → `committed` | `released`; a reservation whose TTL elapses without commit returns to available (never silently commits).

## P2.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `AT-E001` | attenuation violation or `unknown_dimension` | deny (issuance blocked; use-time denied) |
| `AT-E002` | missing or corrupt parent delegation | deny |
| `AT-E003` | parent-graph cycle | reject at issuance |
| `AT-E004` | budget race lost / over-budget | deny the losing request |
| `AT-E005` | integer overflow or unit mismatch | indeterminate ⇒ deny |
| `AT-E006` | revoked hop | deny whole chain |
| `AT-E007` | expired hop or expired approval-budget window | deny |
| `AT-E008` | depth cap exceeded | reject at issuance; deny at use |
| `AT-E009` | status unavailable for a hop | deny consequential |

No error maps to allow. All are terminal for the request; a new request is needed after the operator fixes the chain.

## P2.6 Security considerations

Mitigated by this point: cap laundering across hops (ancestor reservation), type confusion (P3 typed values), approver downgrade (obligation union), data-class laundering (subset rule), window extension (interval inclusion), permission cross-product (pair semantics), forged-narrow-at-issue/wider-at-use (both issuance and use-time verification).

Not mitigated: a compromised intermediate hop can still deny or narrow (availability attack), a stolen hop signing key (P19), and a downstream that ignores the broker's scope because it accepts the same static key from elsewhere (P8/P9 coverage grades). Constraints may reveal customer policy structure; treated as mandate-class confidential.

## P2.7 Privacy considerations

Constraint values can include amounts, system names and data-class labels. Receipts MUST store digests and references for these, not raw values (P13). Delegation subjects are references (issuer+subject), not emails. Budget keys MUST NOT embed personal data; if a deployment needs per-user budget keys, the key MUST be an opaque identifier mapped outside the evidence chain.

## P2.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Random valid chains satisfy child ⊑ parent on all dimensions. | A mutated attenuator that widens one dimension is caught by the property test. | Hand-built chain where dimensions individually narrow but the combination widens is caught. |
| R02 | Pair intersection admits only pairs present in both. | The historical separate-list intersection (actions ∩ actions, systems ∩ systems) is caught by the mutated-implementation test. | `(read, prod-db)` + `(delete, staging)` must not yield `(delete, prod-db)`. |
| R03 | Each dimension's boundary case (equal) passes; narrower passes. | Each dimension's widening case fails. | `cosign_above` lowered (fewer approvals) is rejected; obligations removed is rejected. |
| R04 | A registered kind attenuates. | An unregistered kind aborts issuance. | Smuggling a new kind through an alias name still aborts (registry keyed by canonical kind). |
| R05 | Three-hop chain: child consumes; ancestors' remaining caps all decrease atomically. | A post-hoc sum implementation over-concedes under concurrency and is caught. | The "$2,000 becomes $6,000 across three hops" case is denied. |
| R06 | Revoking a middle hop denies the leaf on the next call with a receipt. | A gate that checks only the leaf status allows and is caught. | A cached status inside max-age is used; past max-age it denies. |
| R07 | Malformed attribute denies. | A default-false evaluator that allows on parse error is caught. | JSON `"2000"` string against numeric cap is indeterminate. |
| R08 | Depth 3 chain accepted; cycle rejected at issuance. | A self-parent delegation is rejected, not looped. | A DAG that reconverges to an ancestor is rejected as a cycle. |
| R09 | A signed chain that exceeds the root cap is denied at use. | Verifying signatures only (no attenuation at use) is caught. | An attacker re-signs a valid-looking but widened hop; use-time check denies. |
| R10 | Minor-unit arithmetic exact at the cap boundary. | Float arithmetic that loses a cent is caught. | `int64` overflow via two large caps denies instead of wrapping. |

## P2.9 Conformance profile

`agentid-conformance/P2/v1-core`: P2-R01..R10. `v1-full`: adds R11. An implementation may claim P2 without P14, but any claim of multi-hop delegation requires the pair-semantics negative control to pass against a mutated attenuator, and the evidence MUST be published.

## P2.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P2-R01 | `partial` | Attenuation is tested for creation, audience, stage and pack projection (point file §9; LIMITATIONS "Mandate pack" projections checked to narrow). Full-dimension lattice is not proven. |
| P2-R02 | `target` | The V7 standards verification corrected the design model (implicit Cartesian product of action × system); whether the shipped validator enforces pair semantics end to end is not recorded in LIMITATIONS or HLD §9, so no today label is claimed here. |
| P2-R03 | `partial` | Multiple dimensions exist in the shipped predicate set (`eq, in, max, min, window, sum_max, cosign_above` - LIMITATIONS "Mandate compiler MVP"); the full rule table is not evidenced. |
| P2-R04 | `target` | Exhaustive attenuation-table test over registered kinds is not recorded. |
| P2-R05 | `target` | Hierarchical atomic budgets are target (point file §9); today budgets exist as predicates. |
| P2-R06 | `partial` | Chain verification and status-list checking ship (LIMITATIONS S2-04 "VerifyChain", status-list partial); per-hop revocation of descendants is not recorded as complete. |
| P2-R07 | `partial` | Deny on invalid/unknown arguments ships in MCP paths (LIMITATIONS "Receipted gate denials": invalid-arguments mint denial receipts); the three-valued totality is not evidenced as complete. |
| P2-R08 | `target` | The companion standards matrix reports depth cap 3 shipped; that source is outside this repo's today ledger (LIMITATIONS/HLD §9), so no today label is claimed. Cycle rejection is not recorded. |
| P2-R09 | `partial` | `VerifyChain` verifies chain and hash; full attenuation re-verification at use is not recorded as complete (LIMITATIONS S2-04 remaining items). |
| P2-R10 | `partial` | Typed predicates ship; overflow/unit behavior is not evidenced end to end. |
| P2-R11 | `target` | Property-based generator + mutation harness is not recorded as shipped. |

## P2.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Are approval obligations unioned at every hop or resolved per level? (Union is the safe semantics.) | Profile/policy | Profile specification review. |
| 2 | Reservation vs post-hoc accounting for concurrent siblings - reservation is stricter but needs the durable store. | Gate/persistence | P12 durable consumption store availability. |
| 3 | Fixed unit registry (USD minor units, seconds, bytes) or per-predicate units? | Policy/types | Cross-harness pack design. |

---

# P3. Typed predicates and budgets are exact

**Impact:** supporting (load-bearing for P2 and P11). **Invariants touched:** I2, I7.

## P3.1 Scope and conformance target

This point governs constraint evaluation: the typed value model, three-valued combination, budget consumption, and the parser strictness that evaluation depends on. It does not govern the attenuation of predicates across hops (P2) or the verdict vocabulary (P11).

Conformers: the **decision core** (gate evaluator), the **budget store**, and any **predicate library** extension.

## P3.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P3-R01 | MUST | Every constraint MUST be a typed predicate evaluated against the envelope, over a tagged value union with no implicit conversion between kinds. | I2 | T-P3-R01 | §B P3 §3 |
| P3-R02 | MUST | Predicate combination MUST be deny-overrides over three-valued logic: any False ⇒ deny; else any Indeterminate ⇒ deny; else all True ⇒ allow. There is no default allow and no boolean default. | I7 | T-P3-R02 | §B P3 §3 |
| P3-R03 | MUST | A string MUST NOT satisfy a numeric bound; a value with unit X MUST NOT compare to unit Y; comparison across kinds MUST be Indeterminate. | I7 | T-P3-R03 | §B P3 §4 |
| P3-R04 | MUST | A total order MUST be defined per type: time normalized to UTC with a skew policy; decimals in minor units with explicit currency. A naive time is Indeterminate. | I7 | T-P3-R04 | §B P3 §4 |
| P3-R05 | MUST | Budget consumption MUST be idempotent per action nonce and atomic across ancestor keys; a budget token is single-use and bound to the envelope digest. | I2 | T-P3-R05 | §B P3 §3 |
| P3-R06 | MUST | Every predicate kind MUST have a truth table covering well-formed and malformed inputs, and a predicate kind without one MUST fail the build. | I7 | T-P3-R06 | §B P3 §4 |
| P3-R07 | MUST | Parsers MUST reject duplicate JSON object keys (never last-wins), NaN and Infinity in decimals, and any value that cannot be represented exactly in the declared type. | I7 | T-P3-R07 | §B P3 §6 |
| P3-R08 | MUST | If the budget store is unavailable, consequential actions MUST be denied (fail closed); reads MAY proceed only as the mandate's read policy explicitly allows, and that policy MUST NOT reach a consequential effect. | I7 | T-P3-R08 | §B P3 §5 |
| P3-R09 | MUST | Time-window evaluation MUST follow an explicitly declared boundary convention (half-open `[from, until)` recommended) in UTC; if the convention is not declared, the result MUST be Indeterminate. | I7 | T-P3-R09 | §B P3 §10 |
| P3-R10 | SHOULD | The truth tables and malformed-input corpus SHOULD be published as language-neutral golden vectors consumable by any future implementation. | I6 | T-P3-R10 | §B P3 §8 |

## P3.3 Data model

```text
AttributeValue (tagged union - exactly one payload set)
  kind  enum REQUIRED  string | int | decimal | bool | time | set
  unit  string CONDITIONAL  REQUIRED for decimal ("USD-minor", "s", "B", ...); forbidden for bool/time
  payload  depends on kind

TypedPredicate
  kind  enum REQUIRED  eq | in | max | min | window | sum_max | cosign_above
  field string REQUIRED  envelope path
  operand AttributeValue REQUIRED
  budget_key string CONDITIONAL  REQUIRED for sum_max

EvalResult = False | True | Indeterminate(reason)

Budget token
  key digest | amount | unit | envelope_digest | nonce | ttl | state
```

Evaluation is total: for every (predicate, envelope) pair it returns exactly one EvalResult, including on malformed input.

## P3.4 State machines

Budget token lifecycle (the only stateful object in this point):

| State | Event | Guard | Next |
|---|---|---|---|
| `reserved` | commit | envelope digest matches; token unused | `committed` (terminal) |
| `reserved` | release | operator/rollback | `released` (terminal) |
| `reserved` | ttl elapse | no commit occurred | `released` (never auto-commit) |
| `committed` | any | - | rejected (single use) |

Evaluation pipeline: `received → parsed → typed → evaluated → combined → verdict`. A failure at any stage yields `Indeterminate(reason)` and the combination rule turns that into deny. There is no stage that yields allow on failure.

## P3.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `PR-E001` | malformed attribute / predicate JSON | Indeterminate ⇒ deny |
| `PR-E002` | duplicate JSON key | Indeterminate ⇒ deny |
| `PR-E003` | NaN / Infinity / non-finite decimal | Indeterminate ⇒ deny |
| `PR-E004` | unit mismatch or cross-kind comparison | Indeterminate ⇒ deny |
| `PR-E005` | checked-arithmetic overflow | Indeterminate ⇒ deny |
| `PR-E006` | budget store unavailable | deny consequential |
| `PR-E007` | budget double-spend (lost race) | deny losing request |
| `PR-E008` | required attribute missing from envelope | Indeterminate ⇒ deny |
| `PR-E009` | undeclared window convention | Indeterminate ⇒ deny |

No error maps to allow.

## P3.6 Security considerations

Mitigated: type confusion, unit confusion, overflow, NaN-like values, unicode homoglyph keys (keys are compared exactly as canonical bytes; the envelope canonicalization P10 detects duplicate logical keys), duplicate JSON keys, budget double-spend.

Not mitigated: a predicate author writing the wrong bound (policy correctness is P1/P11), a compromised budget store (P19), and side channels from evaluation timing (target; not claimed).

## P3.7 Privacy considerations

Attribute values can be sensitive (amounts, identifiers, resource names). Receipts MUST store digests and references, not raw attribute values (P13). Truth-table vectors in the public corpus MUST use synthetic values only. Budget keys MUST be opaque identifiers, not personal data (P2).

## P3.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Each kind evaluates over a matching envelope value. | A float where an int is declared is not coerced; it is Indeterminate. | A JSON number `1e3` against an int operand is rejected, not silently 1000. |
| R02 | One False among Trues ⇒ deny; one Indeterminate among Trues ⇒ deny; all True ⇒ allow. | An implementation with "default True" is caught by an empty-predicate-set case that must deny (no allow by default). | False + Indeterminate ⇒ deny (never "Indeterminate wins as allow"). |
| R03 | `500` int satisfies `max 500`. | `"500"` string against `max 500` must be Indeterminate, never True. | `"USD-minor"` amount compared to `"USD"` unit is Indeterminate. |
| R04 | UTC times compare correctly across offsets. | A naive timestamp is Indeterminate. | A time exactly at the skew boundary is decided by the declared policy, not by host clock. |
| R05 | Same nonce consumed twice: second is rejected. | A non-atomic reserve allows two concurrent spends; test with N parallel reservations. | A token replayed against a different envelope digest is rejected. |
| R06 | Table-driven test enumerates every registered kind and asserts a truth table exists. | A new kind added without a table fails the build. | A kind present in the registry but unreachable through the parser still needs a table. |
| R07 | Strict parser accepts well-formed input. | `{"a":1,"a":2}` is rejected, not last-wins. | `NaN`, `Infinity`, `-0` in a decimal are rejected. |
| R08 | Store down ⇒ consequential denied with receipt. | A store-down path that allows is caught. | Store down for a read under an explicit read policy still cannot reach a consequential effect. |
| R09 | Half-open window: `from` inclusive, `until` exclusive, in UTC. | An undeclared convention yields Indeterminate. | A boundary time exactly at `until` is denied (half-open), not allowed. |

## P3.9 Conformance profile

`agentid-conformance/P3/v1-core`: P3-R01..R09. `v1-full`: adds R10. An implementation may claim P3 only with truth tables per kind; a partial predicate set is allowed if the unregistered kinds are refused (P2-R04) rather than defaulted.

## P3.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P3-R01 | `shipped` | Typed predicates (`eq, in, max, min, window, sum_max, cosign_above`) ship in the decision core (point file §9; LIMITATIONS "Mandate compiler MVP"). |
| P3-R02 | `partial` | Deny-overrides is the validator's fail-closed combining (HLD §9: routed MCP paths fail closed); three-valued totality across all paths is not evidenced. |
| P3-R03 | `partial` | Typed values ship; the no-coercion guarantee is not evidenced exhaustively. |
| P3-R04 | `partial` | Time is seconds-only with no fractional and `TotalFor` is string-typed (LIMITATIONS "MaxClockSkew, issued_at, TotalFor, time" - not checked, not robust); full total order is target. |
| P3-R05 | `partial` | Replay markers and durable stores are separate namespaces; `Ledger.ConsumeApproval` is atomic in-memory, a nil ledger disables replay, and the durable store is not crash-absolute (LIMITATIONS F2). Idempotence per nonce and ancestor-atomicity is not complete. |
| P3-R06 | `target` | No build-time truth-table completeness gate recorded. |
| P3-R07 | `partial` | Strict decoding exists in several surfaces (e.g. template strict decoding, TOML duplicate rejection - LIMITATIONS); duplicate-key rejection across all parsers is not proven. |
| P3-R08 | `partial` | Fail-closed on policy unavailable ships (LIMITATIONS F1 scope; control-plane client MaxAge rule); budget-store-specific behavior is not recorded. |
| P3-R09 | `target` | Window boundary convention is an open question (point file §10); not pinned. |
| P3-R10 | `target` | No published language-neutral vector suite (LIMITATIONS: Go-only; no second-language verifier). |

## P3.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Exact unit registry contents and who governs additions. | Policy/types | Cross-harness pack design (P2 open q3). |
| 2 | Does a budget reservation survive gate restart? | Gate/persistence | Durable consumption store (P12). |
| 3 | Are `window` boundaries half-open, and in which timezone? | Profile | Profile specification review; this spec requires only that the convention be declared. |

---

# P4. Authority has a lifecycle

**Impact:** supporting (load-bearing for P8's "why bother"). **Invariants touched:** I1, I6.

## P4.1 Scope and conformance target

This point governs expiry, revocation, rotation, recertification, kill switch and break-glass for every authority object (mandate, delegation, approval, lease, session, key, status list). It does not govern who approves (P7) or how evidence is retained (P15).

Conformers: the **gate**, the **broker** (leases), the **status-list issuer/consumer**, and **key-custody operations** (`rotate`, kill-switch controls).

## P4.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P4-R01 | MUST | Every authority object (mandate, delegation, approval, lease, session) MUST carry a structural expiry; an object without expiry MUST be rejected at load/issue. | I7 | T-P4-R01 | §B P4 §2 |
| P4-R02 | MUST | Every consequential call MUST consult status within the declared max-age or MUST be denied. A revoked or expired object stops the next call, not the next session. | I1 | T-P4-R02 | §B P4 §4 |
| P4-R03 | MUST | No cache may extend a revocation beyond the declared bound, where the effective bound is bundle TTL + status max-age + clock skew (HLD target ≈ 20.5 min, tunable per mandate). Push MAY shorten it; pull is the floor. | I1 | T-P4-R03 | §B P4 §3 |
| P4-R04 | MUST | Status-list versions MUST be monotonic; a status list older than the last accepted version MUST be rejected (rollback resistance). | I6 | T-P4-R04 | §B P4 §4 |
| P4-R05 | MUST | Key rotation MUST support an overlap window, and a retired key MUST verify only inside that overlap; a rotation record MUST be signed and re-verifiable after the fact. | I6 | T-P4-R05 | §B P4 §4 |
| P4-R06 | MUST | Break-glass MUST be explicit, scoped, expiring, dual-controlled, and post-hoc reviewed with a review receipt before closure. It MUST NOT be a silent fail-open. | I7 | T-P4-R06 | §B P4 §4 |
| P4-R07 | MUST | A kill switch MUST exist per agent and per mandate; activation MUST deny every scope beneath it and every denial MUST carry a receipt naming the switch. | I1 | T-P4-R07 | §B P4 §4 |
| P4-R08 | MUST | An offline bundle MUST state the status age it relies on and MUST distinguish historical validity from current authority: past max-age it reports `VALID_AT_DECISION_TIME` with the age, never "currently valid authority". | I6 | T-P4-R08 | §B P4 §2, §A.5 C2 |
| P4-R09 | MUST | When the status source is unavailable, write/spend MUST be denied; reads MAY proceed only under an explicit mandate read policy. | I7 | T-P4-R09 | §B P4 §5 |
| P4-R10 | MUST | A mandate past its recertification window MUST be treated as `recert_due` and consequential actions under it MUST require re-approval per the mandate's lifecycle rules. Recertification decisions MUST be recorded. | I2 | T-P4-R10 | §B P4 §2 |
| P4-R11 | SHOULD | Status distribution SHOULD support a push channel where the deployment provides one, with the same contract as pull (monotonic versions, signed, bounded age). | I1 | T-P4-R11 | §B P4 §8 |

## P4.3 Data model

```text
StatusList
  issuer string REQUIRED | version uint64 REQUIRED | valid_until time REQUIRED
  bitmap []byte REQUIRED (privacy-preserving: hashed subjects)
  signature Signature REQUIRED

RevocationEntry
  subject string REQUIRED (opaque hashed id) | reason string REQUIRED | effective_at time REQUIRED

Lease
  id string REQUIRED | system string REQUIRED | scopes []string REQUIRED
  issued_at time REQUIRED | ttl duration REQUIRED | revoked_at *time OPTIONAL

KillSwitch
  scope string REQUIRED (agent:<id> | mandate:<digest> | fleet)
  activated_at time REQUIRED | by Ref REQUIRED | re_enabled_at *time OPTIONAL | re_enabled_by Ref OPTIONAL

BreakGlassGrant
  id string REQUIRED | scope string REQUIRED | justification string REQUIRED
  dual_signatures []Signature REQUIRED (≥ 2 distinct) | expires_at time REQUIRED
  review_receipt_id string CONDITIONAL  REQUIRED before closure
```

Rotation record: `retired/<kid>.rotation.json` with old/new kid, overlap boundary, operator, reason, successor public key, signed by the successor key.

## P4.4 State machines

Authority object (generic): `issued → active → (expired | revoked)`, both terminal for that object; a re-issue creates a new object with a new id. A cached status entry: `fresh → stale` at max-age; `stale` is unusable for consequential calls.

Break-glass: `requested → granted` (requires two distinct signatures and an expiry) `→ active → expired → review_pending → closed` (requires a review receipt). Any other transition, including reactivation of an expired grant, is rejected.

Kill switch: `inactive → active → re_enabled`; re-enable requires an authorized actor and a receipt; while `active` every scope beneath denies. Unknown state (unreadable switch record) denies.

## P4.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `LC-E001` | status source unavailable | deny write/spend; reads only per policy |
| `LC-E002` | status older than max-age | deny consequential |
| `LC-E003` | status version rollback | reject the list; keep last-good; if none, deny |
| `LC-E004` | signer unavailable, receipt cannot be minted | stated gap: decision is not silently allowed; queue an unsigned record is target |
| `LC-E005` | break-glass expired or unreviewed | deny; closure blocked until review |
| `LC-E006` | kill switch active | deny with receipt naming the switch |
| `LC-E007` | key used outside overlap | reject signature |
| `LC-E008` | break-glass without second signature | refuse grant |

No error maps to allow.

## P4.6 Security considerations

Mitigated: stolen long-lived token (short TTLs), departed employee still authorized (recertification + status), revocation-list privacy (hashed bitmap), compromised revocation key (signed monotonic lists, anchored externally), replay of an old status list (version monotonic), kill-switch abuse (dual control for re-enable, receipts), break-glass insider hole (dual control + post-hoc review).

Not mitigated: a compromised status issuer can revoke at will (availability) or fail to publish (bounded by max-age deny); a compromised clock (bounded by skew, made evident by anchors); a signer outage (no receipt can be minted - stated).

## P4.7 Privacy considerations

Revocation lists reveal targets if unhashed: subjects MUST be hashed/opaque. Break-glass justifications are free text and may contain sensitive incident detail: they live in evidence with retention policy, access controlled, and MUST NOT be echoed into public surfaces. Kill-switch actor identities are references.

## P4.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | All objects load with expiry. | An approval without expiry is rejected (a shipped regression class: allow paths silently flipped to BLOCKED under fail-closed expiry checks - LIMITATIONS reviewer fix pass). | A zero-value time is rejected as missing, not treated as epoch. |
| R02 | Revoke mid-session: next call denied with receipt. | A gate that checks status only at session start allows and is caught. | Revocation just after a cached read: denied at the next call inside the bound. |
| R03 | At 20.5 min bound, the cache is cold. | A cache that serves past the bound allows and is caught. | Push unavailable: pull floor still enforces the bound. |
| R04 | Newer version accepted. | A rolled-back version is rejected. | A same-version list with different content is rejected (version monotonic, content pinned). |
| R05 | Verification works inside overlap; fails outside. | A gate that accepts a retired key forever is caught. | Dual-control rotation: concurrent approvers yield exactly one rotation (LIMITATIONS rotation ceremony). |
| R06 | Dual-signed expiring grant with review closes. | Single-signature grant is refused; expired grant is denied. | A grant without review receipt cannot close. |
| R07 | Kill switch denies all scopes beneath. | A switch that only denies the exact agent id (not descendants) is caught. | Kill switch record unreadable ⇒ deny. |
| R08 | Bundle within max-age prints current validity; past it prints `VALID_AT_DECISION_TIME` + age. | A verifier that prints "valid" past max-age is caught. | A bundle whose status is now revoked prints the revocation, never plain valid. |
| R09 | Status down: write denied with receipt. | A status-down path that allows a write is caught. | Read under explicit policy allowed; read cannot escalate to write. |
| R10 | Past recertification window: consequential requires re-approval. | A gate that ignores `recert_due` is caught. | Recertification record with a stale mandate digest is rejected. |
| R11 | Push update shortens the bound. | A push that is unsigned or older-versioned is ignored. | Push revocation followed by pull older list: monotonic check keeps the revocation. |

## P4.9 Conformance profile

`agentid-conformance/P4/v1-core`: P4-R01..R10. `v1-full`: adds R11. A deployment claiming "instant revocation" MUST have passed R02/R03 and MUST publish its declared bound; without them the only permitted wording is "revocation bounded by max-age".

## P4.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P4-R01 | `shipped` | Expiry is structural (point file §9; LIMITATIONS shows expiry checks as fail-closed behavior). |
| P4-R02 | `partial` | Status-list revocation is partial with opt-in `status_file` mtime refresh (LIMITATIONS "Revocation file refresh"); not every object consults status per call. |
| P4-R03 | `partial` | `MaxStatusAge`/clock skew are wired where the profile carries them (LIMITATIONS S2-18 partial: `VerifyChainSkew`; time policy remains incomplete); no combined bound is claimed (point file §9). |
| P4-R04 | `target` | Monotonic version rejection is not recorded as shipped. |
| P4-R05 | `shipped` | Rotation ceremony with signed records, overlap expiry, and dual control shipped 2026-12-13 (LIMITATIONS "Rotation ceremony"). KMS custody shipped (AWS/GCP KMS, signer command). |
| P4-R06 | `target` | Break-glass grants are not recorded as shipped. |
| P4-R07 | `partial` | `RevokeSystem` kill-switch fails closed (LIMITATIONS "Broker leases MVP"); per-agent and per-mandate kill switches are target. |
| P4-R08 | `partial` | Evidence verify prints PQ legs and verdicts (LIMITATIONS "PQ pending verdict"), but status-age reporting and the `VALID_AT_DECISION_TIME` distinction are target (C2 resolution is design). |
| P4-R09 | `partial` | Fail-closed on policy unavailable ships (LIMITATIONS F1 scope); status-source-specific read policy is not recorded. |
| P4-R10 | `target` | Recertification workflow is not recorded as shipped. |
| P4-R11 | `target` | Push channel is target (open question, owner control-plane). |

## P4.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Push vs pull per deployment. | Control-plane | Roadmap step 7 pilot. |
| 2 | How does the wrapper hot-reload a fetched pack without dropping in-flight decisions? | Gate | HA deployment trial. |
| 3 | Is the kill switch itself revocable with a receipt, and who may activate it (dual control for re-enable)? | Gate/security | Kill-switch design review. |

---

# P5. Principal, agent and approver are distinct signed roles

**Impact:** supporting (load-bearing for approval integrity). **Invariants touched:** I3, I4.

## P5.1 Scope and conformance target

This point governs role separation: which identity may assert what, from which evidence, and what the envelope and approval may never carry. It does not govern attestation mechanics (P6) or approval lifecycle (P7).

Conformers: the **gate** (session binding, reserved-key handling), the **approval verifier**, and the **OIDC assertion verifier**.

## P5.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P5-R01 | MUST | Three role identities MUST be distinct with distinct evidence: principal (human/org, OIDC-verifiable reference), agent (workload, attestation-backed), approver (human authorized for an action class). The agent MUST be structurally unable to assert principal or approver identity. | I3 | T-P5-R01 | §C P5 §2 |
| P5-R02 | MUST | No agent-controlled input may map to `principal`, `approver` or `actor`; reserved keys in agent input MUST be ignored and flagged in the receipt, never honored. | I3 | T-P5-R02 | §C P5 §4 |
| P5-R03 | MUST | The actor MUST be taken from the session binding, never from the payload. | I3 | T-P5-R03 | §C P5 §4 |
| P5-R04 | MUST | An approval MUST verify only if the approver holds the required role, `approver != actor`, and the approval key is distinct from the agent key. | I4 | T-P5-R04 | §C P5 §4 |
| P5-R05 | MUST | The principal MUST be a property of the mandate chain, not of a call; a per-call principal assertion MUST NOT change the effective principal. | I2 | T-P5-R05 | §C P5 §4 |
| P5-R06 | MUST | OIDC assertions MUST be validated for `iss`, `aud`, `exp`, `nbf`, and `alg` (never `none`, never HMAC for an RS/ES key); the JWKS source MUST be pinned or allowlisted, and an unknown `kid` MUST deny. | I3 | T-P5-R06 | §C P5 §4 |
| P5-R07 | MUST | "Acts for" MUST be an explicit signed delegation link, never an implied header or naming convention. | I2 | T-P5-R07 | §C P5 §2 |

## P5.3 Data model

```text
PrincipalRef  subject string | issuer string | claims_digest digest
AgentRef      id string | attestation_digest digest | trust_domain string
ApproverRef   subject string | role string | assertion_source enum(oidc|key|channel)
Approval      request_id | envelope_digest | mandate_head | approver ApproverRef
              decision approve|reject | signed_at | expires_at | signature | key_ref
```

The envelope `actor` is built by the gate from the session. Reserved input keys: `principal`, `approver`, `actor`, `system`, `action`, `caps`.

## P5.4 State machines

Approval authority: `role_holder` → `asserted` (OIDC/key verified) → `authorized_for_action` (registry role matches mandate rule) → `consumed` (P7/P12). A failed assertion or role check is terminal for that approval. An approver whose key is revoked moves to `revoked` (status list) and every unconsumed approval by that approver is unusable.

## P5.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `ID-E001` | reserved key supplied by agent | ignore + flag; not an error the agent can exploit |
| `ID-E002` | approver key not in registry / wrong role | deny |
| `ID-E003` | approver == actor | deny |
| `ID-E004` | OIDC invalid (expired, wrong aud, alg confusion, unknown kid) | deny; no fallback to unverified claims |
| `ID-E005` | principal asserted per call | ignored; receipt flags |
| `ID-E006` | implied "acts for" (no delegation link) | deny |

No error maps to allow.

## P5.6 Security considerations

Mitigated: impersonation, confused deputy, header injection, approval forgery through chat, OIDC mix-up, key confusion by `kid` label. The rule that a *signed* approval is not a *trusted* approval until the registry check passes is normative.

Not mitigated: a compromised IdP (P19), a legitimate approver acting maliciously within role (P7 dual control), and social engineering of the approver (mandate tightening is the answer, not human training).

## P5.7 Privacy considerations

Principal/agent references in receipts are pseudonymous by default (issuer+subject, not email). The approver's identity is recorded because accountability requires it; it MUST be a reference, and the receipt stores the approval digest and approver reference, not full context.

## P5.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Valid three-role chain with proper approval proceeds. | An agent-signed "approval" is rejected. | An agent that supplies a principal header is ignored, not obeyed. |
| R02 | Reserved keys are stripped and flagged. | A gate that forwards `principal` from tool args fails. | A nested reserved key inside arguments is also stripped. |
| R03 | Actor equals the session agent. | A payload `actor` changes the actor in a wrong implementation. | Session replay from another agent's session fails attestation (P6). |
| R04 | Registry-listed role-holder approval verifies. | Approver without role; approver == actor; approval key == agent key each rejected. | A key with a valid-looking `kid` but absent from the registry is rejected. |
| R05 | Principal from mandate chain is stable across calls. | A call-time principal override is rejected. | A delegated child still reports the root principal, not the intermediate agent. |
| R06 | Valid RS256/ES256 assertion accepted. | `alg: none` rejected; HMAC with RS public key rejected; wrong audience rejected. | Unknown `kid` with JWKS unreachable denies (last-good keys only). |
| R07 | Explicit delegation link accepted. | Name-based "acts for" header rejected. | A chain with a skipped link fails. |

## P5.9 Conformance profile

`agentid-conformance/P5/v1-core`: P5-R01..R07. Any claim of "trusted approver" additionally requires P5-R04 and P7-R05 and the registry pinning of P1-R11; without them the only permitted wording is "signed approver".

## P5.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P5-R01 | `partial` | Subject/actor types are carried in delegations and receipts (point file §9; standards matrix I.2). |
| P5-R02 | `target` | Reserved-key stripping is not recorded as shipped. |
| P5-R03 | `partial` | Actor is session-derived in MCP paths; the full reserved-key guarantee is not evidenced. |
| P5-R04 | `partial` | `checkTrustedApprover` is opt-in and production-wired for MCP only; it adds key presence + match + `approver != actor`, but approval-embedded `approver_keys` are not trusted (LIMITATIONS S2-06). |
| P5-R05 | `partial` | Principal in mandate chain exists; per-call override rejection is not specifically recorded. |
| P5-R06 | `shipped` | OIDC operator identity on approval endpoints (RS256/ES256, JWKS file or URL, iss/aud/exp/nbf enforced, `none`/HMAC rejected) ships (LIMITATIONS "OIDC operator identity"; standards matrix OIDC row). The approver-assertion extension is target. |
| P5-R07 | `partial` | Signed delegation is current mandate authoring (LIMITATIONS "Public value surfaces", 2026-12-09 round 5: authoring fragmented across signed delegation, profile and tool mappings); an explicit prohibition of implied headers is not recorded. |

## P5.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Is the approver's identity carried by an OIDC subject, a key, or both? | Approvals | Needed before the trusted-approver registry is enforced. |
| 2 | Can the principal be a non-human org identity (workload), or only a human/org OIDC subject? | Mandate | Mandate schema review. |
| 3 | How is an approver's departure propagated to the approval registry (SCIM)? | Control-plane | SCIM integration design. |

---

# P6. Agent identity is attested, not declared

**Impact:** supporting. **Invariants touched:** I3.

## P6.1 Scope and conformance target

This point governs workload attestation at session binding: what counts as attestation evidence, when it is verified, what is bound into the receipt, and what production mode must refuse. It does not govern the principal or approver (P5) or credential issuance (P9).

Conformers: the **gate** (session binding), the **attestor** (SPIRE, mTLS, software attestation, cloud workload identity), and the **receipt** (attestation digest field).

## P6.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P6-R01 | MUST | Production mode MUST reject dev attestors at startup; the process refuses to start (same mechanism class as production rejection of `*DevSigner`). | I3 | T-P6-R01 | §C P6 §4 |
| P6-R02 | MUST | Attestation MUST be verified at decision time or within a declared max age at session binding; it MUST never be trusted from the payload. | I3 | T-P6-R02 | §C P6 §4 |
| P6-R03 | MUST | The attestation evidence digest MUST be in the signed receipt and bound to the session. | I3 | T-P6-R03 | §C P6 §4 |
| P6-R04 | MUST | The trust domain MUST be allowlisted; the agent MUST NOT choose its attestor or trust domain. | I3 | T-P6-R04 | §C P6 §2 |
| P6-R05 | MUST | Attestation replay MUST be prevented by session nonce binding and a short expiry. | I3 | T-P6-R05 | §C P6 §5 |
| P6-R06 | SHOULD | One production attestor SHOULD be the documented default per deployment shape (SPIRE optional, mTLS, cloud workload identity). | I3 | T-P6-R06 | §C P6 §8 |

## P6.3 Data model

```text
Attestation
  method enum REQUIRED  spire | mtls | sw-attest | dev
  trust_domain string REQUIRED
  evidence_digest digest REQUIRED
  verified_at time REQUIRED
  expires_at time REQUIRED (short)

Attestor interface: Verify(context, evidence) -> (Attestation, error)
Gate config: attestor(kind), trust_domain_allowlist, max_attestation_age
```

## P6.4 State machines

Session state: `unbound → attested` (evidence verified within max age) `→ bound` (nonce bound, receipt digest available) `→ active → closed`; `attested` expires to `unbound` after max age and requires re-verification. `dev` attestation is only constructible when the deployment is non-production; in production the process refuses to start (terminal configuration error).

## P6.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `WA-E001` | attestor unavailable | no session; deny |
| `WA-E002` | attestation stale | re-verify; deny if not |
| `WA-E003` | wrong/undeclared trust domain | deny |
| `WA-E004` | replayed attestation (different session) | deny |
| `WA-E005` | dev attestor in production | process refuses to start |

No error maps to allow.

## P6.6 Security considerations

Mitigated: impersonation, attestation replay, downgrade to dev, cross-domain claim. Not mitigated: a compromised attestor (P19 broker security; trust root is external), and a harness host that lies about the workload (P8 G4 deployment property).

## P6.7 Privacy considerations

Attestation evidence is recorded as a digest in the receipt, never raw evidence. Workload identifiers (trust domain, SPIFFE ID) may be pseudonymous deployment identifiers; they MUST NOT contain personal data.

## P6.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Production with a real attestor starts. | Production with dev attestor refuses to start. | A dev attestor renamed to a non-dev kind is still rejected by construction (kind is not a string the caller sets). |
| R02 | Fresh attestation binds a session. | Attestation copied from the payload is ignored. | Stale attestation past max age is re-verified or denied. |
| R03 | Receipt carries the session's attestation digest. | A receipt with a mismatched digest fails verification. | A receipt from another session's attestation fails. |
| R04 | Allowlisted domain accepted. | Undeclared domain rejected. | Agent-supplied trust domain is ignored. |
| R05 | Nonce-bound attestation accepted once. | Replay in a second session fails. | Replay within the same session is idempotent, not a second binding. |

## P6.9 Conformance profile

`agentid-conformance/P6/v1-core`: P6-R01..R05. `v1-full`: adds R06. A deployment may not claim "attested identity" while running a dev attestor; the only permitted wording there is "development attestor".

## P6.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P6-R01 | `target` | A dev attestor exists and is not for production (VISION P6), but production attestor rejection is not recorded in LIMITATIONS/HLD §9, so no today label is claimed. Production rejects `*DevSigner` (LIMITATIONS F1) - a different object, not evidence for attestors. |
| P6-R02 | `target` | No production attestor is the default (point file §9). |
| P6-R03 | `target` | Attestation digest in receipts is not recorded as shipped. |
| P6-R04 | `target` | The companion agent-identity matrix reports a SPIFFE ID verifier; that source is outside this repo's today ledger, so no today label is claimed. SPIRE attestation is target. |
| P6-R05 | `target` | Replay prevention at attestation level is not recorded. |
| P6-R06 | `target` | Default production attestor is an open question (owner platform). |

## P6.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Which production attestor is the default (SPIRE optional, mTLS, cloud workload identity)? | Platform | Adoption friction vs identity strength pilot. |
| 2 | Per-session or per-call attestation? (Session binding with short max age is the working assumption.) | Architecture | Latency budget vs risk on long sessions. |
| 3 | Can the harness host provide attestation the agent cannot tamper with? | Architecture | Harness capability survey. |

---

# P7. Approval is bound, single-use and contextual

**Impact:** supporting (load-bearing for I4). **Invariants touched:** I4, I2.

## P7.1 Scope and conformance target

This point governs the approval artifact and its binding contract: request contents, decision signature, single-use consumption, expiry, role and dual control, context integrity, and rejection recording. It does not govern who the approver is at the identity layer (P5) or the atomic consumption store (P12).

Conformers: the **approval service/workflow**, **channel adapters** (Slack, ticket, IdP), and the **gate** (consumption).

## P7.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P7-R01 | MUST | An ApprovalRequest MUST carry envelope digest, mandate head, chain head, effect summary, amount, resource, reason code, approver role, threshold hit, nonce, `created_at` and `expires_at`. | I4 | T-P7-R01 | §C P7 §3 |
| P7-R02 | MUST | An approval MUST authorize only the exact `(envelope_digest, mandate_head)` pair; a mismatch on either MUST deny. | I4 | T-P7-R02 | §C P7 §4 |
| P7-R03 | MUST | Approval consumption MUST be atomic and single-use: at most one execution per approval, enforced in the durable store. | I4 | T-P7-R03 | §C P7 §4 |
| P7-R04 | MUST | An expired approval MUST deny, including expiry crossed during handling; a new request is then required. | I4 | T-P7-R04 | §C P7 §4 |
| P7-R05 | MUST | The approver MUST hold the role the mandate requires for that effect/amount, checked against the pinned registry. | I4 | T-P7-R05 | §C P7 §4 |
| P7-R06 | MUST | Above configured thresholds, two distinct approvers with distinct keys MUST approve (dual control). | I4 | T-P7-R06 | §C P7 §4 |
| P7-R07 | MUST | Displayed facts MUST be derived from the envelope. Agent-supplied reason text MUST be labeled untrusted and sanitized, and MUST NOT be authoritative for any displayed fact. | I4 | T-P7-R07 | §C P7 §4 |
| P7-R08 | MUST | A rejection MUST be recorded with a receipt, not silently dropped. | I6 | T-P7-R08 | §C P7 §4 |
| P7-R09 | MUST | The approval decision MUST be signed by the approver's key; a decision signed by the agent's key MUST be rejected. | I4 | T-P7-R09 | §C P7 §3 |
| P7-R10 | SHOULD | The system SHOULD keep at most one open request per action class per approver and expose a paging-rate metric, so request flooding cannot manufacture fatigue. | I4 | T-P7-R10 | §C P7 §5 |

## P7.3 Data model

```text
ApprovalRequest
  id | envelope_digest | mandate_head | chain_head
  action | system | resource | amount AttributeValue
  reason_code | reason_text (UNTRUSTED, labeled) | approver_role | threshold_hit
  nonce | created_at | expires_at

ApprovalDecision
  request_id | envelope_digest | mandate_head
  approver ApproverRef | decision approve|reject | channel_ref
  signed_at | expires_at | signature | key_ref
```

## P7.4 State machines

Approval: `requested → approved | rejected | expired`; `approved → consumed` (atomic, terminal) or `approved → expired` if not consumed in time. `consumed` is terminal and cannot authorize a second execution. A `rejected` request can never become `approved`; a new request is needed. Unknown/unreadable state denies.

## P7.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `AP-E001` | digest or mandate-head mismatch | deny |
| `AP-E002` | already consumed | deny |
| `AP-E003` | expired | deny |
| `AP-E004` | approver lacks role | deny |
| `AP-E005` | dual control unsatisfied | deny (pending second approval) |
| `AP-E006` | agent-key-signed decision | deny |
| `AP-E007` | approval service down | threshold actions deny; in-mandate routine unaffected |
| `AP-E008` | approver key revoked | deny |

No error maps to allow.

## P7.6 Security considerations

Mitigated: forged chat approval, prompt injection in the approval context, approver phishing (signed decisions), key theft (registry + status), nonce leakage (nonce in request, not sufficient alone), rubber-stamping (metric + mandate tightening rule: if humans rubber-stamp, the mandate gets tightened, not the humans).

Not mitigated: a compromised channel adapter can misdeliver but cannot forge a signed decision; a compromised approver key is bounded by dual control and status; an approver who is coerced is out of scope (recorded).

## P7.7 Privacy considerations

Approval context contains action details; the receipt records the approval digest and approver reference, not full context. Reason text is untrusted free text: it MUST be bounded in length, sanitized, and excluded from any display that could be mistaken for authoritative facts. Approver references are pseudonymous.

## P7.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | A full request carries all fields. | A request missing mandate head is rejected. | A request whose amount is a string `"50000"` is rejected (typed value, P3). |
| R02 | Exact pair approves once. | Replaying the approval on a different action fails; an older mandate version fails. | Same envelope, same digest, different mandate head fails. |
| R03 | N=2 parallel executions with one approval: exactly one proceeds. | N=2 both proceed in a wrong implementation; caught. | Crash after consume, before execution: no second execution; outcome `not_executed` or `unknown` (P12). |
| R04 | Unexpired approval consumes. | Expired approval denies. | Expiry crossed while the approver is deciding: deny + new request. |
| R05 | Role-holder approves. | Wrong-role approver denied. | Registry swapped without mandate change: deny (P1-R11). |
| R06 | Two distinct approvers approve. | One approver signing twice with two keys fails (same subject); one key reused fails. | The agent's key cannot be one of the two. |
| R07 | Displayed amount/resource come from the envelope. | A display that shows the agent's reason text as the amount fails. | Injection text in the reason field is rendered labeled/literal, never interpreted. |
| R08 | Rejection mints a receipt. | A silent-drop implementation fails. | Rejection receipt is chain-verified like an allow. |
| R09 | Approver-key signature verifies. | Agent-key signature rejected. | An approval signed by the approver but with a `kid` label claiming the agent is rejected by key material, not label. |
| R10 | Second open request for the same class is collapsed or paged once. | Request flood produces N pages in a wrong implementation; caught by the metric. | Paging rate above threshold raises an alert. |

## P7.9 Conformance profile

`agentid-conformance/P7/v1-core`: P7-R01..R09. `v1-full`: adds R10. A deployment may claim "bound approval" only with R02/R03/R09 passing; otherwise the only permitted wording is "approval recorded".

## P7.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P7-R01 | `partial` | Requests carry a subset today; the full field set (envelope digest, chain head, typed amount) is not complete (LIMITATIONS: `approval_request_id` transient + reserved, not retained; generated approval lacks `approval_id` etc.). |
| P7-R02 | `partial` | Approvals bind delegation/action in the shipped workflow, but `envelope_digest` in the receipt is a known gap (LIMITATIONS: `envelope_digest` recompute is a hard blocker; approval binds delegation id and action, not the canonical envelope digest). |
| P7-R03 | `partial` | `Ledger.ConsumeApproval` is atomic in-memory; optional durable replay markers exist (SQLite `approvals.db`, `O_EXCL` file marker); **not exactly-once**, not crash-absolute (LIMITATIONS F2). |
| P7-R04 | `partial` | Approval expiry is checked fail-closed (reviewer fix: allow paths flipped to BLOCKED under fail-closed expiry checks, demo regenerated); the full "expiry crossed during handling" semantics is not evidenced. |
| P7-R05 | `partial` | `RequireTrustedApprover` + `TrustedApproverKeys` are opt-in, production MCP only (LIMITATIONS S2-06/S2-07). |
| P7-R06 | `target` | Dual control as an enforced gate is not recorded as shipped (mandate widening dual-sign exists separately). |
| P7-R07 | `partial` | Approval context is partly envelope-derived; agent text labeling is not recorded as complete. |
| P7-R08 | `partial` | Reject is supported in the workflow (`Reject` in LIMITATIONS S2-22 partial); a rejection receipt is not recorded. |
| P7-R09 | `partial` | The review endpoint requires `approval_reviewer_key` signer for approve (LIMITATIONS "Approval channel transport" - 503 without); whether the decision object itself carries the approver signature is partial (approval authenticity separate, F4/F5/F13). |
| P7-R10 | `target` | One-open-request and paging-rate metric are HLD metrics without numbers (point file §10). |

## P7.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Which channel is the reference transport (Slack shipped, ticket/IdP target)? | Approvals | First non-Slack deployment. |
| 2 | How is dual control displayed without becoming an approval UI (conflict C3)? | Product/approvals | UX review against the artifact-surface decision (A3). |
| 3 | Is approval delegation (an approver handing off) in scope, and how is it signed? | Product | Threat-model review. |
| 4 | What is the paging-rate alert threshold? | Operator | Pilot data. |

---

> **P8-A implemented 2026-12-25:** this consolidated SPEC.md is a frozen 2026-12-22 snapshot; canonical P8 labels and today-status live in `specs/P08-one-path.md` §P8.10 (P8 `partial`: R05/R08/R09 shipped, R01/R02/R03/R04/R06/R07/R10/R11 partial).
# P8. There is exactly one path

**Impact:** core. **Invariants touched:** I1, I3.

## P8.1 Scope and conformance target

This point governs non-bypassability: the coverage predicate, the graded claim G1-G4, the coverage report, gate config integrity, environment scrub, and the bounds on shadow. It does not govern credential custody itself (P9) or harness discovery (P16).

Conformers: the **gate/broker**, the **harness adapter/wrapper**, the **deployment** (for G3/G4 evidence), and **`agentid doctor coverage`**.

## P8.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P8-R01 | MUST | Every effect path MUST be classified by the coverage predicate `Covered(p) := Custody(p) ∧ NoAlternateCredential(p) ∧ GateOnPath(p) ∧ ConfigIntegrity(p)`. | I1 | T-P8-R01 | §D P8 §2 |
| P8-R02 | MUST | Non-bypassability MUST be claimed only for paths where the coverage predicate holds, at the grade the deployment has demonstrated (G2 is the minimal claim; G3 adds the egress allowlist; G4 adds OS confinement). Custody alone (G1) MUST NOT be reported as non-bypassable. A grade MUST be printed by a generated coverage report and MUST NOT be inferred upward. | I1 | T-P8-R02 | §D P8 §2 |
| P8-R03 | MUST | The agent process MUST hold no downstream secret: an environment/file-descriptor inspection MUST find none of the configured secret material. | I5 | T-P8-R03 | §D P8 §4 |
| P8-R04 | MUST | The gate MUST refuse to start when its config, binary or keys are writable by the agent's OS user, when the pinned config digest mismatches, when a configured credential name is present in the child environment, or when production uses a dev signer or dev attestor. | I3 | T-P8-R04 | §D P8 §3 |
| P8-R05 | MUST | Every configured consequential tool MUST appear in the coverage report as covered (with grade) or `UNCOVERED` (with an owner). The report MUST be generated, never hand-written, and an unwired path is a defect, not a caveat. | I1 | T-P8-R05 | §D P8 §4 |
| P8-R06 | MUST | A shadow trial MUST NOT apply to an uncovered path and MUST NOT apply to an irreversible effect class (spend, delete, deploy, privilege, export). A shadow trial MUST be time-boxed with an expiry and reported as advisory, never as enforced. | I1 | T-P8-R06 | §D P8 §4, §A.5 C1 |
| P8-R07 | MUST | The gate's effective config digest MUST be recorded at startup and included as the policy digest in each receipt, so any config change is visible. | I3 | T-P8-R07 | §D P8 §4 |
| P8-R08 | MUST | Child processes on a covered path MUST receive a scrubbed environment, and reserved authority fields from agent input MUST be stripped (P5-R02). | I3 | T-P8-R08 | §D P8 §2 |
| P8-R09 | MUST | For a static-key downstream, the broker MUST either execute the call itself or inject the key at call time; the agent MUST NOT receive the key (P9). | I5 | T-P8-R09 | §D P8 §2 |
| P8-R10 | MUST | If inspection finds an alternate credential, the path MUST be reported `UNCOVERED`/grade-failed, never passed. | I1 | T-P8-R10 | §D P8 §7 |
| P8-R11 | SHOULD | The deployment SHOULD document egress allowlisting (G3) and OS confinement (G4) with reproducible evidence templates. | I1 | T-P8-R11 | §D P8 §8 |

## P8.3 Data model

```text
CoverageReport
  grade string            // highest grade proven across all paths, or per-path
  paths []PathCoverage    // (harness, tool, system, custody, scrubbed, gate_on_path, config_pinned, grade)
  uncovered []UncoveredPath  // {harness, tool, system, owner, reason}
  excluded []ExcludedPath    // {path, reason: non-consequential | out-of-scope}
  generated_at time
  evidence_digest digest  // inspection artifact digest; a claim only with the artifact

ShadowTrial
  mandate_digest | scope | effect_classes | starts_at | expires_at | status advisory|concluded
```

## P8.4 State machines

Path: `unclassified → covered(grade) | uncovered(owner) | excluded(reason)`. A path never moves upward in grade without a new generated report and its evidence digest; it moves downward automatically when inspection fails.

Shadow trial: `proposed → active` (requires covered path, reversible classes only, expiry set) `→ expired → concluded` (report written). `active → aborted` on any discovered alternate credential. Any trial request on an irreversible class or uncovered path is refused.

## P8.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `NB-E001` | gate/broker down | agent loses access by construction on covered paths (G2+); at G1, stated |
| `NB-E002` | alternate credential detected | path grade-failed; no I1 claim |
| `NB-E003` | gate config/binary/keys agent-writable | refuse to start |
| `NB-E004` | config digest mismatch | deny |
| `NB-E005` | hook binary absent | harness proceeds under its own permissions - stated gap; the path is `UNCOVERED` |
| `NB-E006` | shadow requested on irreversible or uncovered | refuse |

No error maps to allow.

## P8.6 Security considerations

Mitigated: prompt injection trying to disable the gate (cannot reach config/keys; attempt recorded as denial), compromised agent runtime credential exfiltration, config tampering, downgrade to a weaker harness (coverage report). Not mitigated: egress without deployment policy (grade stays G2), a harness with no spawn surface to bind a session (listed uncovered), a compromised broker (P19), and a host-level credential the inspection cannot see (G4 evidence limitation - stated).

## P8.7 Privacy considerations

Coverage reports contain harness/tool names and owners: internal operational data, not customer content. They MUST NOT embed secrets or credential-bearing downstream URLs. Inspection artifacts are digests plus metadata.

## P8.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | A G2 deployment's path classifies covered with all four predicates true. | A path missing custody is not covered. | A path where gate is on route but an inherited fd reaches the downstream is not covered. |
| R02 | Report prints G2 with evidence. | With egress unenforced the report prints G2, not G3. | Grade never increases because the operator asserts it; only a generated report with evidence digest can. |
| R03 | Inspection finds no configured secret material in agent env/files/fds. | An extra copy of the downstream credential in the agent env is detected (NC1). | Secret in an inherited fd or a sibling harness config is detected. |
| R04 | Gate starts with correct ownership/digest. | Agent-writable config ⇒ refuse to start (NC2). | Digest mismatch after a config swap ⇒ deny; dev signer in production ⇒ refuse. |
| R05 | Report lists every configured consequential tool. | An unmapped consequential tool silently absent fails (NC4). | A tool added after the report generation appears as uncovered on the next run. |
| R06 | Reversible-class shadow on a covered path with expiry runs. | Shadow on spend class refused. | Shadow on an uncovered path refused; expiry reached ⇒ trial ends. |
| R07 | Startup log carries the config digest; receipts carry it as policy digest. | A receipt with a stale policy digest is detected. | A config change without a new digest is impossible (digest is computed from effective config). |
| R08 | Child env is scrubbed; reserved keys stripped. | A child that inherits the parent env with a secret fails. | A nested reserved key is stripped too. |
| R09 | Static-key downstream: broker executes; agent sees nothing. | Agent env containing the key is refused. | Injection path where the agent could log argv containing the key fails the redaction test (P9). |
| R10 | Clean inspection passes. | With an alternate credential, the path is grade-failed. | A credential hidden behind a metadata endpoint name is searched for by the inspection checklist; if not found, the report cannot claim G4 (honest limit). |
| R11 | G3 evidence template reproducible. | A G3 claim without the egress artifact is rejected. | Egress allowlist that permits the downstream directly fails the G3 evidence. |

## P8.9 Conformance profile

`agentid-conformance/P8/v1-core`: P8-R01..R10. `v1-full`: adds R11. A deployment may claim "I1 at grade G" only with a generated coverage report and its evidence digest; otherwise the permitted wording is "custody on routed paths".

## P8.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P8-R01 | `partial` | Coverage predicate implemented (custody requires gate-side resolvability evidence; Connector execution counts as custody); configuration-shape classification — host reachability proof is deployment evidence. Canonical: specs/P08-one-path.md §P8.10. |
| P8-R02 | `partial` | Generated report grades per path (G2 max from code); G3/G4 require well-formed evidence digests from real artifact files (`--egress-evidence-file`), bound into the evidence digest; artifact content semantics remain deployment evidence (D-15). |
| P8-R03 | `partial` | Name-only env inspection + credential checklist scan (env shape + known credential files); wrap children env-scrubbed. Fd/metadata runtime proof on arbitrary agent processes is deployment inspection. |
| P8-R04 | `partial` | Startup refusals: group/world-writable or unreadable config, agent-UID-owner-writable config, writable key files, digest pin mismatch, missing hook binary (also call-time), production dev signer/shadow. Gate binary checked at startup via `gateBinaryWritable` (world/agent-group/agent-owner); single-UID dev deployments refuse (documented). |
| P8-R05 | `shipped` | `doctor coverage` generates the report (covered-with-grade or UNCOVERED+owner; read-only excluded), pure JSON, exit 1 on defects incl. load refusals and zero-path reports. |
| P8-R06 | `partial` | Shadow requires `shadow_expires_at` at construction (NB-E006); pre-Act guard refuses irreversible/unclassified/failed-integrity; trial records active→expired tracked on the wrapper. Custody-less child-forward paths remain shadow-triable (wrap/proxy use) while grading UNCOVERED. |
| P8-R07 | `partial` | Effective config digest (tools/fleet/profile/attestation/unknown-rule/recertify/break-glass/TTL/URI/trusted flag+key content/auto-register/shadow/hook/lifecycle) pinned by compile, recomputed on reload, stamped as receipt `policy_digest` (Act + denial). Exclusions: PolicyProvider profiles, signer identity. Pin is unsigned same-file tamper-evidence. |
| P8-R08 | `shipped` | `wrap` children run with scrubbed env (configured + credential-shaped names removed, snapshot-aware); reserved authority fields stripped (P5/P10). |
| P8-R09 | `shipped` | Gate resolves static credentials server-side and executes downstream calls itself; agent/child never receives the key (wrap scrub enforced). |
| P8-R10 | `partial` | Alternate-credential checklist (env shape + known files + configured-name absence) grade-fails paths via doctor inspection input; arbitrary host credential hunting remains deployment inspection. |
| P8-R11 | `partial` | Evidence-file digests bind G3/G4 to real artifacts; templates shipped in `docs/reference/coverage-evidence.md`; artifact production remains (D-15 narrowed). |

## P8.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | How far can egress enforcement go in typical deployments; is a forward proxy acceptable? | Platform | G3 pilot. |
| 2 | Can the harness host also host the broker in every target harness? | Architecture | Harness matrix review (D12 assumes yes). |
| 3 | What is the G3/G4 evidence format an auditor can re-run? | Security | Audit rehearsal. |
| 4 | On hosts without OS confinement, is G2 enough to claim I1? (This design: only where inspection shows no alternate credential, and say so.) | Security/architecture | Founder decision; recorded as A5. |

---

# P9. Credentials are brokered just in time

**Impact:** core. **Invariants touched:** I5.

## P9.1 Scope and conformance target

This point governs credential custody and lease issuance: where secrets live, what a lease may authorize, how it is bounded and revoked, and what is recorded. It does not govern the decision itself (P10/P11) or the coverage grade (P8).

Conformers: the **broker** (secret providers, lease manager, executor), **downstream adapters**, and the **evidence plane** (lease records).

## P9.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P9-R01 | MUST | The broker MUST hold every downstream credential; the agent process MUST NOT receive the secret in any form (env, file, fd, argv). | I5 | T-P9-R01 | §D P9 §4 |
| P9-R02 | MUST | No lease MUST be issued and no downstream connection opened for a deny. | I5 | T-P9-R02 | §D P9 §4 |
| P9-R03 | MUST | Lease scopes MUST be a subset of the envelope's authorized permission; a lease for action A MUST NOT execute action B. | I5 | T-P9-R03 | §D P9 §4 |
| P9-R04 | MUST | Lease TTL MUST be ≤ min(mandate session scope, downstream max TTL); revocation MUST stop the next call bounded by TTL. | I5 | T-P9-R04 | §D P9 §4 |
| P9-R05 | MUST | For static-key-only downstreams the broker MUST hold the key and execute or inject; the documentation MUST NOT claim the downstream enforces scope when it cannot. | I5 | T-P9-R05 | §D P9 §2, §A.5 C5 |
| P9-R06 | MUST | Every lease issue and revocation MUST be recorded in the evidence plane with the envelope digest (lease id or digest; never the secret). | I6 | T-P9-R06 | §D P9 §4 |
| P9-R07 | MUST | A provider/vault failure MUST deny consequential; a lease failure after an allow MUST return `not_executed` with no downstream call. | I7 | T-P9-R07 | §D P9 §5 |
| P9-R08 | MUST | When a downstream rejects the scoped credential, the declared per-system fallback policy applies and the broker MUST NOT silently broaden to a static key. | I7 | T-P9-R08 | §D P9 §5 |
| P9-R09 | MUST | Secrets MUST NOT be written to logs, receipts, or argv; a redaction test MUST fail any broker log containing a secret value. | I5 | T-P9-R09 | §D P9 §6 |
| P9-R10 | MUST | Leases MUST be revocable by lease id and by system kill switch, and MUST NOT outlive the mandate's session scope. | I5 | T-P9-R10 | §D P9 §4 |
| P9-R11 | SHOULD | The broker SHOULD prefer the executor shape (broker makes the downstream call) over lease injection wherever the downstream permits it. | I5 | T-P9-R11 | §D P9 §3 |

## P9.3 Data model

```text
SecretProvider (env | file | command | vault | aws | gcp | chain): Resolve(ctx, name) -> Secret
CredentialCapability { system, supports []{scoped_token, oauth_exchange, static_key}, min_ttl, max_ttl }
Lease { id, system, scopes, ttl, binding (envelope digest | session id), issued_at, revoked_at? }
LeaseManager { Issue(ctx, subject, action, scopes, ttl) -> Lease  // only after Allow
               Revoke(lease_id); RevokeSystem(system) }
Executor { Execute(ctx, envelope, lease) -> DownstreamResult }
```

Provider ladder resolves secrets; `broker_dir` persists lease metadata and revocations, **never secrets**.

## P9.4 State machines

Lease: `requested → issued` (requires an allow and a reservation) `→ active → (expired | revoked)`; `issued` without a binding is invalid. A lease can never move `revoked → active`. System kill: `active → system_revoked` invalidates all leases for that system. Unknown state denies.

## P9.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `Q-E001` | provider/vault down | deny consequential |
| `Q-E002` | lease issuance failed after allow | `not_executed`; no downstream call |
| `Q-E003` | downstream rejects scoped credential | declared fallback only; never broaden silently |
| `Q-E004` | lease scope exceeded | deny; revoke lease |
| `Q-E005` | lease expired | deny; re-request |
| `Q-E006` | redaction failure (secret in log) | treat as incident; fail the test/run |
| `Q-E007` | binding mismatch (envelope digest) | deny |

No error maps to allow.

## P9.6 Security considerations

Mitigated: credential exfiltration from the agent, confused-deputy lease reuse, secret leakage into logs/receipts/argv, provider compromise (bounded by TTL and kill switch). Not mitigated: broker memory compromise (P19), a downstream that accepts the same static key from a non-brokered path (P8 grade), and downstream-side logging of the secret (outside our boundary - stated).

## P9.7 Privacy considerations

Secrets are never written to evidence. Receipts carry lease id/digest. Provider names and systems may be sensitive operational data; treat as confidential. Secret values MUST NOT appear in crash dumps: the broker SHOULD minimize secret lifetime in memory (target).

## P9.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Compromised agent inspects env/files/fds; finds nothing. | A path that injects the secret into the child env fails. | Secret in argv is detected by the redaction test. |
| R02 | Allow issues a lease; call succeeds. | Deny issues no lease and opens no connection: assert the mock downstream's connection count is zero. | A deny followed by a retried request cannot reuse a pre-opened connection. |
| R03 | Lease for A executes A. | Lease for A cannot execute B. | A lease whose scope string is a prefix/superstring trick (`delete` vs `delete_all`) cannot execute the other. |
| R04 | TTL is min(session, downstream). | A lease TTL longer than session scope is refused. | Revocation during an in-flight call: next call denied within TTL. |
| R05 | Static-key downstream: broker injects; agent sees nothing. | A claim that the downstream enforced scope fails documentation review (P21 test). | Agent env containing the same static key ⇒ refused/uncovered (ties to P8 NC1). |
| R06 | Each issue/revoke has an evidence record with envelope digest. | Missing record fails. | Record containing the secret fails the redaction test. |
| R07 | Provider down ⇒ deny with receipt. | A provider-down path that allows fails. | Lease failure after allow yields `not_executed`, never a `succeeded` receipt. |
| R08 | Declared fallback applies. | Silent switch to a broader static key fails. | Fallback cannot escalate scope beyond the envelope. |
| R09 | Logs redacted. | A log with the secret fails. | Error paths and panic output are also scanned. |
| R10 | Revoke by id stops the next call; system kill stops all. | A revoked lease still active fails. | Re-enable after system kill requires authority and a receipt; old leases stay dead. |

## P9.9 Conformance profile

`agentid-conformance/P9/v1-core`: P9-R01..R10. `v1-full`: adds R11. A deployment may claim "credential custody" only with R01/R02/R09 passing; otherwise the wording is "secrets held by the wrapper".

## P9.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P9-R01 | `partial` | Wrapper-held static secrets on routed paths; an opt-in lease broker exists (LIMITATIONS "Broker leases MVP"); the agent never seeing the secret is not true on all routed paths. |
| P9-R02 | `partial` | Leases issue from `SecretFor` after checks; deny-before-downstream is the shipped behavior on wrapped fail-closed production MCP paths (LIMITATIONS F1). Full no-connection proof is not recorded. |
| P9-R03 | `partial` | Per-action scope checks exist for session leases (LIMITATIONS "Session leases"); full subset proof is not recorded. |
| P9-R04 | `partial` | Lease TTL and `RevokeSystem` ship (1m per-call, 5m session TTL); bound by mandate session scope is partial. |
| P9-R05 | `partial` | Static-key custody exists on configured paths; the honest per-downstream statement is a documentation rule that is partially honored (LIMITATIONS F1 scope). |
| P9-R06 | `partial` | Receipts record decisions; lease issue/revoke evidence records are not fully recorded. |
| P9-R07 | `partial` | `not_executed` exists as a result status (LIMITATIONS: `allowed_pending` + `result`); full failure ordering is an open item ("no no-downstream-on-failure ordering complete", F2). |
| P9-R08 | `target` | Declared per-system fallback policy is not recorded. |
| P9-R09 | `partial` | Redaction exists in broker paths; a redaction test gate is not recorded as comprehensive. |
| P9-R10 | `partial` | `RevokeSystem` and per-call leases ship; lease-id revocation and session-scope bound are partial. |
| P9-R11 | `partial` | Executor shape exists as a design (point file: lease-injection is the fallback); today's dominant shape is wrapper-held secrets. |

## P9.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Lease granularity per-call vs per-session (default per-call). | Broker | Roadmap step 3. |
| 2 | Does the broker act as an OAuth token-exchange endpoint (RFC 8693) or only a secret holder? | Broker/standards | Interop review (P20). |
| 3 | How is "the downstream actually enforced the scope" verified when it cannot? (Today: it cannot; broker-side only.) | Broker/security | Downstream capability matrix. |
| 4 | Are leases sender-constrained (DPoP/mTLS) in V1 or later? | Broker | Downstream support survey. |

---

# P10. The envelope is canonical and the executed action is the decided action

**Impact:** core. **Invariants touched:** I1, I4, I6.

## P10.1 Scope and conformance target

This point governs the envelope: canonicalization, digest, reserved-key dominance, schema pinning, and the identity between the decided action and the executed action. It does not govern the verdict logic (P11) or the receipt format (P13).

Conformers: the **gate** (envelope construction), the **executor/broker** (payload derivation), the **approval service** (binding), and the **verifier** (digest recomputation).

## P10.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P10-R01 | MUST | Envelope serialization MUST be deterministic and typed, producing a stable digest: duplicate keys rejected, numbers typed, Unicode normalized per the canonical form, map order irrelevant. | I6 | T-P10-R01 | §D P10 §2 |
| P10-R02 | MUST | Operator-owned fields MUST override anything agent-supplied; reserved authority keys in agent input MUST be stripped and flagged in the receipt. | I4 | T-P10-R02 | §D P10 §3 |
| P10-R03 | MUST | The tool identity and the tool schema/manifest digests MUST be pinned in the envelope. | I1 | T-P10-R03 | §D P10 §2 |
| P10-R04 | MUST | There MUST be no TOCTOU: the executor receives the same immutable envelope object that was decided on, and the downstream request MUST be derived from that envelope by broker code, never re-encoded from agent input. | I1 | T-P10-R04 | §D P10 §2 |
| P10-R05 | MUST | The digest MUST depend only on canonical content; no timestamp, nonce-generated randomness, or ambient state may enter the digested body beyond fields the envelope defines. | I6 | T-P10-R05 | §D P10 §4 |
| P10-R06 | MUST | A mutation of the envelope between decision and execution MUST abort with `not_executed` (digest mismatch), never execute. | I1 | T-P10-R06 | §D P10 §4 |
| P10-R07 | MUST | A tool schema or manifest change between decision and execution MUST block execution. | I1 | T-P10-R07 | §D P10 §4 |
| P10-R08 | MUST | An approval MUST bind the same envelope digest the decision uses (P7-R02). | I4 | T-P10-R08 | §D P10 §4 |
| P10-R09 | MUST | Canonicalization MUST be idempotent: `canonicalize(parse(canonicalize(e))) == canonicalize(e)` for every valid envelope. | I6 | T-P10-R09 | §D P10 §4 |
| P10-R10 | MUST | Two envelopes differing only in attribute type (`500` vs `"500"`) MUST have different digests. | I6 | T-P10-R10 | §D P10 §7 |
| P10-R11 | SHOULD | The original envelope SHOULD be retained (privacy-reviewed) so the receipt's `envelope_digest` can be recomputed rather than merely length-checked. | I6 | T-P10-R11 | §D P10 §8 |

## P10.3 Data model

```text
Envelope
  action string REQUIRED | system string REQUIRED | resource {type, id} REQUIRED
  attributes map<string, AttributeValue> REQUIRED  // typed (P3)
  actor AgentRef REQUIRED        // from session (P5), never payload
  delegation_id string REQUIRED | nonce string REQUIRED | stage string REQUIRED
  provenance []string REQUIRED
  tool_schema_digest digest REQUIRED | tool_manifest_digest digest REQUIRED
  policy_digest digest REQUIRED
  digest digest REQUIRED         // SHA-256 over canonical form excluding digest

Agent arguments live under `args`. Reserved keys stripped from agent input:
system, action, resource, delegation_id, actor, principal, approver, caps,
stage, nonce, policy_digest, tool_schema_digest.
```

## P10.4 State machines

Envelope at the gate: `constructed` (from session + operator mapping + agent args) `→ decided` (verdict recorded) `→ [approval_pending → approved] → executing` (digest re-checked) `→ executed | not_executed | unknown`. Any digest mismatch at `executing` moves to `not_executed`. There is no transition from `not_executed` to `executed`; a retry is a new request.

## P10.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `EN-E001` | duplicate key / NaN / unicode ambiguity at parse | deny |
| `EN-E002` | agent-supplied reserved key | ignore + flag |
| `EN-E003` | schema/manifest drift | block; `not_executed` |
| `EN-E004` | envelope mutated after decision | abort; `not_executed` |
| `EN-E005` | digest mismatch between approval and decision | deny |
| `EN-E006` | nonce replay | consumed (P12); deny |

No error maps to allow.

## P10.6 Security considerations

Mitigated: TOCTOU, parameter smuggling, canonicalization collisions, authority-field injection, schema confusion, approval/execution mismatch. Not mitigated: a compromised broker process that mutates the envelope in memory (P19); a downstream that ignores what it is sent (outside boundary); the agent reading its own args (not a secret).

## P10.7 Privacy considerations

Attributes may hold sensitive arguments (personal data, amounts). Receipts MUST carry the digest plus references and redacted summaries, never raw payloads. Retaining the original envelope (R11) MUST be privacy-reviewed: encrypted at rest, retained per P15, or stored as refs plus digest when the payload is sensitive.

## P10.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Golden canonical forms for each type. | Key-reordered input with different bytes canonicalizes to the same digest; a canonicalizer that preserves order fails. | Duplicate keys and lone surrogates are rejected, not normalized away. |
| R02 | Reserved key ignored and flagged. | An agent-supplied `system` changes the executed system in a wrong implementation; caught. | Reserved key nested inside `args` is not stripped (it is a normal arg) but is never interpreted as authority. |
| R03 | Schema digest pinned. | A tool whose schema changed after the mandate compiled is blocked. | Manifest digest mismatch also blocks. |
| R04 | Executed payload fields equal envelope-derived fields. | Re-encoding agent input at execution is caught by a field-equality test. | A downstream payload with one extra agent-controlled field fails. |
| R05 | Digest stable across runs. | A digest including a timestamp changes between runs; caught. | Digest of the same envelope with different map order is equal. |
| R06 | Mutation harness flips one byte in the execution copy ⇒ abort. | An executor that re-reads agent input instead of the decided envelope executes the mutated action; caught. | Mutation after the digest check but before the socket write is prevented by passing the immutable object. |
| R07 | Schema change between decide and execute blocks. | An executor that ignores the schema digest executes; caught. | Manifest change only (same schema) also blocks. |
| R08 | Approval digest equals decision digest. | Approval for a different envelope digest denies. | Same digest, different mandate head denies (P7-R02). |
| R09 | Property test over random envelopes. | A canonicalizer that is not idempotent on floats fails. | Exponent forms (`1e3` vs `1000`) converge only if the type is the same; otherwise they differ. |
| R10 | Typed difference produces different digests. | A canonicalizer coercing types produces equal digests; caught. | `true` vs `"true"` also differ. |
| R11 | Retained envelope recomputes the receipt digest. | A length-only check passes a tampered digest; caught by recompute. | Retention artifact with raw sensitive payload fails the privacy review gate. |

## P10.9 Conformance profile

`agentid-conformance/P10/v1-core`: P10-R01..R10. `v1-full`: adds R11. Claiming "bound to what ran" requires R04/R06/R08 passing; otherwise the wording is "envelope recorded".

## P10.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P10-R01 | `shipped` | Deterministic typed canonicalization: duplicate keys rejected (existing), lone surrogates/invalid UTF-8 rejected at parse (EN-E001), combining marks rejected (precomposed form required), exponent integral forms converge (1e3 == 1000), map order irrelevant (goldens). |
| P10-R02 | `shipped` | Single derived reserved-key list (authority fields + structural envelope keys); operator mapping overwrites agent values; attempts flagged `reserved_key_ignored` with `spec_code: EN-E002` on every outcome — the Validate-side scan flags only caller-supplied mismatches (gate-stamped operator fields are not false-flagged; direct library callers rely on the same comparison set: identity keys always, actor/delegation/policy by mismatch). Nested `args` keys remain normal args, never authority (structural handling in BuildEnvelope). |
| P10-R03 | `shipped` | Tool schema/manifest digests pinned into every gate envelope (absent schema pins to the empty-schema digest, so later appearance is drift). Wire-schema pin enforced in the proxy against the compiled pin. |
| P10-R04 | `partial` | Gate HTTP and connector paths derive executed payloads from the decided envelope snapshot (deep-copied at construction; flat reconstruction de-synthesizes money). Remaining: direct `Act` library callers still execute from their own maps (decision-only API), and wrap-mode child-forward execution occurs in the child from the forwarded line. |
| P10-R05 | `shipped` | Envelope digest depends only on canonical envelope content (omitempty operator fields; no timestamps/randomness). Receipt body hash still includes issued_at by evidence design (separate from envelope digest). |
| P10-R06 | `shipped` | Executing-stage re-digest (`verifyExecutingEnvelope`, EN-E004) runs before approval consumption and before any downstream effect on gate paths (HTTP executor, connector, child-forward return); falsified at unit level. Direct `Act` library callers execute from their own maps (decision-only API) and wrap-mode child-forward execution occurs in the child from the forwarded line — both outside gate derivation, hence R04 `partial`; shadow-denied forwarding executes the original line by trial design. |
| P10-R07 | `shipped` | Schema/manifest drift blocks with `not_executed` (approval-bound and wire-pin paths, EN-E003); falsified for schema-only, manifest-only, and wire drift. |
| P10-R08 | `shipped` | Approval binds the same recomputed envelope digest + mandate head (P7 rules); digest mismatches deny EN-E005. Legacy amount-only fallback exists only behind explicit `AllowLegacyAmountApproval` (P7-A). |
| P10-R09 | `shipped` | `ParseEnvelope(ToMap)` round-trip is canonicalization-idempotent (property falsifier over generated envelopes incl. money/sets/bools); legacy unstamped envelopes digest identically to pre-P10. |
| P10-R10 | `shipped` | Typed pairs falsified (`500` vs `"500"` on plain attributes differ; money forms converge by P3 synthesis design). |
| P10-R11 | `shipped` | Receipts retain envelope fields (attributes + operator fields, refs only when supplied); the external verifier recomputes the envelope digest from retained fields instead of length-checking (tamper falsifier). Retention is the existing receipt store (no new sensitive payload storage). |

## P10.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Which canonical form is the contract (JCS vs a custom typed form), and does changing it fork verification (one-way door like D6)? | Evidence/formats | Format v2 design review. |
| 2 | How is the original envelope retained for recompute without storing sensitive raw payloads (refs + digest vs encrypted body)? | Evidence | Privacy review. |
| 3 | How is the tool schema pinned across MCP protocol-version negotiation? | MCP adapter | MCP version matrix test. |

---

# P11. Decision semantics are explicit and explainable

**Impact:** core. **Invariants touched:** I7.

## P11.1 Scope and conformance target

This point governs the decision function: totality, default deny, deny-overrides, stage ceilings, unknown-capability handling, reason codes, explanation, and determinism. It does not govern envelope construction (P10) or receipt format (P13).

Conformers: the **decision core**, every **entrypoint** (MCP, hook, HTTP), and the **explain** tool.

## P11.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P11-R01 | MUST | The decision function MUST be total and pure over (envelope, bundle, status, approvals, replay state, now): it returns a verdict for every input, and `now` is injected, never read from the ambient clock inside the function. | I7 | T-P11-R01 | §D P11 §3 |
| P11-R02 | MUST | Default deny: if no permission matches, the verdict is deny. | I7 | T-P11-R02 | §D P11 §4 |
| P11-R03 | MUST | Deny MUST override allow and MUST override approval-required. | I7 | T-P11-R03 | §D P11 §4 |
| P11-R04 | MUST | Indeterminate MUST render as deny, never allow. | I7 | T-P11-R04 | §D P11 §4 |
| P11-R05 | MUST | The requested stage MUST be ≤ the mandate's stage ceiling. | I2 | T-P11-R05 | §D P11 §4 |
| P11-R06 | MUST | An unknown consequential capability MUST resolve to approval-required or denial, never allow. | I7 | T-P11-R06 | §D P11 §2 |
| P11-R07 | MUST | Every verdict MUST carry a stable machine reason code from a versioned catalog and a human-readable explanation generated from evaluated facts; every reason code MUST have a test. | I6 | T-P11-R07 | §D P11 §3 |
| P11-R08 | MUST | The same inputs MUST produce the same verdict (golden tests with `now` fixed). | I6 | T-P11-R08 | §D P11 §4 |
| P11-R09 | MUST | Every verdict, allow or deny, MUST be receipted with its reason. | I6 | T-P11-R09 | §D P11 §4 |
| P11-R10 | MUST | The client contract MUST be that only `allow` permits execution: `approval_required` MUST NOT execute, at every entrypoint. | I7 | T-P11-R10 | §D P11 §6 |
| P11-R11 | MUST | The explanation MUST be derived from the evaluated facts; the full explanation is stored for humans in the receipt, and the agent receives at most a coarse reason. | I7 | T-P11-R11 | §D P11 §6 |

## P11.3 Data model

```text
Verdict
  decision enum REQUIRED  allow | deny | approval_required | indeterminate (rendered as deny)
  reason ReasonCode REQUIRED  from the versioned catalog
  obligations []Obligation REQUIRED (may be empty)
  evidence EvidenceRef REQUIRED  policy digest, chain head, predicate results digest
  explanation string REQUIRED  generated from evaluated facts

ReasonCode catalog (versioned enum; illustrative members):
  allowed, denied_explicit, denied_no_matching_permission, denied_stage_ceiling,
  denied_provenance, denied_expired, denied_revoked, denied_unknown_tool,
  denied_policy_unavailable, denied_indeterminate, approval_required,
  approval_expired, approval_mismatch, replay_rejected, budget_exceeded, drift_blocked
```

## P11.4 State machines

Verdict lifecycle: `evaluated → rendered → receipted`. `approval_required` is a verdict state, not a permit: it transitions to `approved` only by a valid approval (P7), after which the action is re-evaluated (never auto-allowed). Shadow verdicts are stored with `mode: shadow` and can never be persisted as `allow` in enforce mode.

## P11.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `DC-E001` | bundle missing/unparseable | deny `denied_policy_unavailable`, receipted |
| `DC-E002` | unknown tool | deny `denied_unknown_tool` |
| `DC-E003` | malformed predicate/attribute | deny `denied_indeterminate` |
| `DC-E004` | approval needed but absent | `approval_required` (never allow) |
| `DC-E005` | approval expired/mismatched | deny |
| `DC-E006` | replay rejected | deny |
| `DC-E007` | stage above ceiling | deny |
| `DC-E008` | clock-skew-expired approval | deny |

No error maps to allow.

## P11.6 Security considerations

Mitigated: implicit allow, allow-after-deny ordering bugs, reason-code confusion where a client treats `approval_required` as allowed (single decision function, client contract), explanation leaking policy internals to the agent (coarse reason to agent, full explanation in receipt). Not mitigated: policy authoring errors (P1), a compromised decision binary (P19).

## P11.7 Privacy considerations

Reason codes and explanations may name systems, amounts and data classes. The receipt's explanation is subject to the evidence retention policy (P15); the agent-facing reason is coarse by design. Explanations MUST NOT embed raw values that P13 excludes (digests and refs instead).

## P11.8 Test vectors

| Req | Positive | Negative Control | Adversarial |
|---|---|---|---|
| R01 | Every branch returns a verdict; property test over random inputs. | A function that panics or returns empty on malformed input fails. | Clock is fixed: a run near midnight gives the same verdict as at noon for the same `now`. |
| R02 | Empty mandate denies. | A "matches nothing ⇒ allow" implementation fails. | A mandate with an unrelated permission denies. |
| R03 | Deny + allow ⇒ deny; deny + approval-required ⇒ deny. | An ordering bug where allow wins fails. | Indeterminate + deny ⇒ deny. |
| R04 | Indeterminate renders deny. | A client that executes on indeterminate fails. | Indeterminate from a malformed attribute never reaches execution. |
| R05 | Stage at ceiling allows; below allows; above denies. | A stage above ceiling executing fails. | A stage string alias (`side-effect` vs `side_effect`) is rejected, not normalized into permission. |
| R06 | Unknown consequential tool ⇒ approval or deny. | An unknown tool allowed by default fails. | An unknown tool name that collides with a known prefix still resolves to unknown. |
| R07 | Every catalog code has a test; explanation is generated. | An unreachable code or untested branch fails coverage. | Explanation for an allow does not leak predicates that were not evaluated. |
| R08 | Golden verdicts with fixed now. | Nondeterministic map iteration changing obligation order fails. | Same inputs after restart ⇒ same verdict. |
| R09 | Allow and deny both mint receipts. | A deny path without receipt fails. | `approval_required` also receipts its state. |
| R10 | `allow` executes. | `approval_required` executes in a wrong client; caught at each entrypoint. | Shadow verdict never executes as allow in enforce mode. |
| R11 | Explanation lists evaluated predicates. | Storing agent prose as the explanation fails. | Agent receives coarse reason only; a test asserts the full explanation is not returned to the agent. |

## P11.9 Conformance profile

`agentid-conformance/P11/v1-core`: P11-R01..R11 (all MUST). No `full` tier. A deployment may claim "deny by default on routed paths" without P11; "one decision function" requires R01/R02/R03/R10.

## P11.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P11-R01 | `partial` | A decision core ships (documented deny-overrides in `reference/policy-combining.md`); purity with injected `now` is not evidenced. |
| P11-R02 | `shipped` | Default deny on routed paths: MCP unknown-tool rejection, hook mapped-or-deny by default (LIMITATIONS 2026-12-12 hook bullet). |
| P11-R03 | `partial` | Deny-overrides is the fail-closed combining on routed MCP paths (HLD §9: routed MCP paths fail closed); an explicit deny+allow truth-table test is not recorded. |
| P11-R04 | `partial` | Invalid-arguments denial ships on MCP; the full indeterminate-renders-deny contract across all branches is not evidenced. |
| P11-R05 | `partial` | Stage gating ships on production MCP paths (`RequireApprovalForSideEffect` forced in production, LIMITATIONS F1); exhaustive stage-ceiling semantics are not complete (`stage` is a hard-blocker field in the receipt). |
| P11-R06 | `partial` | Unknown tools deny on MCP and unannotated tools classify side_effect (fail-closed); the approval-or-denial routing for all unknown classes is not complete. |
| P11-R07 | `partial` | Reason strings exist; a versioned catalog with a test per code and a generated explanation is target (point file §9). |
| P11-R08 | `target` | Golden determinism tests are not recorded. |
| P11-R09 | `partial` | Receipted denials ship for unknown-tool, invalid-arguments, policy-unavailable; not every verdict path is receipted (LIMITATIONS "Receipted gate denials"). |
| P11-R10 | `partial` | Only-allow-executes holds on wrapped paths; cross-entrypoint enforcement is target. |
| P11-R11 | `target` | `agentid explain` is target (point file §9). |

## P11.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Is the reason code part of the signed receipt contract (versioned enum) or free text? (Design answer: versioned enum.) | Evidence/formats | Receipt schema v2. |
| 2 | How much explanation is stored vs recomputed from the bundle? | Evidence | Bundle availability analysis. |
| 3 | Does the agent see the reason code at all, or only a coarse deny? | Product/security | Leakage review. |

---

# P12. Concurrency, replay and crashes are safe

**Impact:** core. **Invariants touched:** I1, I4, I6.

## P12.1 Scope and conformance target

This point governs atomic consumption, idempotency, crash consistency and the `unknown` outcome. It does not govern approval authorization (P7) or receipt schema (P13), though it defines the ordering those depend on.

Conformers: the **gate**, the **consumption store**, the **executor**, and the **reconciliation tooling**.

## P12.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P12-R01 | MUST | Approval ids, nonces and budget tokens MUST be consumed atomically in a durable store BEFORE the downstream effect. | I4 | T-P12-R01 | §D P12 §2 |
| P12-R02 | MUST | N parallel requests holding one approval MUST produce at most one downstream effect (exactly one on the successful path); no two requests may both reach the downstream. | I4 | T-P12-R02 | §D P12 §4 |
| P12-R03 | MUST | A retry with the same nonce MUST be idempotent: the same outcome or `unknown`, never a second effect. | I4 | T-P12-R03 | §D P12 §4 |
| P12-R04 | MUST | The gate MUST follow the ordering: intent (`allowed_pending` receipt) → consume → execute → append result. A crash after consume and before execute MUST recover as `not_executed` or `unknown`; a crash after execute and before the result append MUST recover as `unknown`, never `succeeded`. | I6 | T-P12-R04 | §D P12 §2 |
| P12-R05 | MUST | `unknown` MUST be a first-class outcome for reconciliation and MUST NOT be an automatic retry instruction; no auto-retry after `unknown`. | I6 | T-P12-R05 | §D P12 §2 |
| P12-R06 | MUST | At-most-once MAY be claimed for the authorization side; exactly-once downstream MUST NOT be claimed. | I6 | T-P12-R06 | §D P12 §2 |
| P12-R07 | MUST | If the consumption store is unavailable, consequential actions MUST be denied (fail closed). | I7 | T-P12-R07 | §D P12 §5 |
| P12-R08 | MUST | A nil or disabled consumption store MUST NOT be permitted for consequential actions in production. | I7 | T-P12-R08 | §D P12 §5 |
| P12-R09 | MUST | Receipt append MUST be serialized per chain so no forked chain is produced. | I6 | T-P12-R09 | §D P12 §5 |
| P12-R10 | SHOULD | The suite SHOULD include a kill -9 fault-injection matrix in CI covering crash points between consume/execute/append. | I6 | T-P12-R10 | §D P12 §8 |

## P12.3 Data model

```text
ConsumptionStore
  Reserve(key, ttl) -> (token, ok, err)   // atomic; ok at most once per key
  Commit(token) -> err
  Release(token) -> err
Keys: "nonce:<n>", "approval:<id>:<envelope_digest>", "budget:<key>:<window>"

IntentRecord { receipt_id, envelope_digest, consumed []string, started_at }
Recovery: intent without result -> unknown (never succeeded, never auto-retried)
```

Backends: file `O_EXCL` + fsync (single host, shipped); SQLite WAL (shipped for approvals); target: a network-safe atomic store for HA (single-writer per fleet or a CAS store).

## P12.4 State machines

Execution: `intent_written → consumed → executing → (executed → result_appended) | (failed → failed_appended) | (unknown → reconciliation)`. `consumed` with no execution after a crash recovers to `not_executed`. `executing` with no result after a crash recovers to `unknown`. `unknown` transitions only by reconciliation with downstream records (never by retry).

## P12.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `CN-E001` | store unavailable | deny consequential |
| `CN-E002` | reserve lost (already consumed) | deny (replay) |
| `CN-E003` | downstream timeout | `unknown`; no auto-retry |
| `CN-E004` | crash between consume and execute | `not_executed` on recovery |
| `CN-E005` | crash between execute and append | `unknown` on recovery |
| `CN-E006` | concurrent append conflict | serialized; retry append only, never the effect |
| `CN-E007` | nil store on consequential production path | refuse/deny |

No error maps to allow.

## P12.6 Security considerations

Mitigated: replay, race, crash-to-skip-receipt, double-spend, ledger tamper (append-only chain). Not mitigated: a compromised store (P19), a downstream that is not idempotent and duplicates on its own retries (outside boundary - hence no exactly-once claim), and multi-region chain merge (deferred, D4).

## P12.7 Privacy considerations

Intent records hold digests, not payloads. Reconciliation records MUST reference downstream ids, not copy their content. Recovery reports are internal operational data.

## P12.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Consume before execute: a downstream call without a consumed token is impossible. | An implementation that executes then consumes is caught by crash injection. | Kill between execute and consume (wrong order) must show the downstream call happened without authorization; the ordering test fails. |
| R02 | N=16 parallel requests, one approval ⇒ at most one downstream call (exactly one on the successful path). | A non-atomic store allows two; the contract test fails. | Two different nonces with the same approval: still one execution. |
| R03 | Retried identical request returns the same outcome, no second call. | A retry that executes twice fails. | Retry after `unknown` returns `unknown`, not a new effect. |
| R04 | kill -9 after consume: recovery `not_executed`; kill -9 after execute: recovery `unknown`. | A recovery that marks `succeeded` after execute-before-append fails. | Chain gap is detectable after a crash during append. |
| R05 | `unknown` recorded with a reconciliation flag. | An auto-retry on `unknown` fails. | `unknown` is never rendered as success in any CLI/JSON view. |
| R06 | Documentation claims at-most-once authorization only. | A doc claiming exactly-once downstream fails the P21 claims test. | Claims gate scans for exactly-once wording without the qualifier. |
| R07 | Store down ⇒ deny. | Store-down allow is caught. | Read-only action under explicit read policy still cannot reserve a budget token for a write. |
| R08 | Production rejects nil store for consequential. | Nil ledger disables replay today (LIMITATIONS F2) - the negative control asserts the target rule rejects it. | Non-production explicit opt-out is labeled. |
| R09 | Concurrent appends produce one chain. | Two writers produce a fork; detector fails. | A fork detected after restart is reported, never silently merged. |
| R10 | Matrix runs in CI. | A crash point that yields `succeeded` fails. | Every crash point has an assertion; an unlisted crash point is a coverage failure. |

## P12.9 Conformance profile

`agentid-conformance/P12/v1-core`: P12-R01..R09. `v1-full`: adds R10. A deployment may claim "safe under concurrency" only with R02/R03/R04 passing against a durable store; otherwise the wording is "serialized in-process".

## P12.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P12-R01 | `partial` | `ConsumeApproval` is atomic under a mutex in memory; optional durable markers and a SQLite approval store ship; not every key is durable before the effect (LIMITATIONS F2, S2-11). |
| P12-R02 | `partial` | In-process mutex serialization gives one execution per approval in one process; multi-process/HA is not proven. |
| P12-R03 | `partial` | Nonce replay rejection exists (nonce checked in `checkApproval`); idempotent retry semantics are not complete. |
| P12-R04 | `partial` | S2-03 result receipts are wired but partial (`allowed_pending` + result); no `unknown` outcome ships; the ordering is not fully atomic (LIMITATIONS S2-03, "Concrete ordering (partial mitigated)"). |
| P12-R05 | `target` | `unknown` is not a shipped outcome (point file §9). |
| P12-R06 | `partial` | No exactly-once claim is made (LIMITATIONS repeats "NOT exactly-once downstream"); at-most-once for the authorization side is not proven beyond the narrow replay marker (LIMITATIONS F2). |
| P12-R07 | `partial` | Fail-closed on policy unavailable ships; store-unavailable-specific behavior is not recorded. |
| P12-R08 | `target` | A nil ledger disables replay today (LIMITATIONS F2); production refusal is the target rule. |
| P12-R09 | `partial` | `mcp` serializes `Act` receipt append (`w.mu`); a full no-fork guarantee across processes is not proven. |
| P12-R10 | `target` | No kill -9 matrix in CI recorded. |

## P12.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Which HA-safe store is the target (CAS KV, Postgres advisory locks, single-writer log)? | Gate/persistence | HA design review. |
| 2 | How is `unknown` reconciled with the downstream's own records (`agentid_mismatch`)? | Evidence | Reconciliation design. |
| 3 | Is a nil ledger ever allowed in production for reads only? (Design: no for consequential.) | Gate | Production profile review. |

---

# P13. The receipt is the decision record

**Impact:** core. **Invariants touched:** I6.

## P13.1 Scope and conformance target

This point governs the receipt: what it binds, how it is identified, signed, chained and versioned, and what it must never contain. It does not govern bundle verification (P14) or retention/erasure (P15).

Conformers: the **PEP/gate** (mints receipts), the **signer**, the **verifier**, and the **sink**.

## P13.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P13-R01 | MUST | Every verdict, allow and deny, MUST produce exactly one receipt. The only exception is the stated signer-down gap, which MUST be surfaced, never silent. | I6 | T-P13-R01 | §E P13 §4 |
| P13-R02 | MUST | The receipt MUST bind actor (agent + attestation digest), principal reference, delegation id and chain head, mandate/policy version digest, envelope digest, approval reference and digest, stage, provenance, downstream outcome, and times. | I6 | T-P13-R02 | §E P13 §2 |
| P13-R03 | MUST | `ID` MUST equal `"rcp_" + Hash(Body without ID)` over a canonical body. | I6 | T-P13-R03 | §E P13 §4 |
| P13-R04 | MUST | Receipts MUST carry dual signatures (ES256 primary + ML-DSA-65). A `pending_pq` receipt MUST verify as `valid_primary_pq_pending`, never plain `valid`, and MUST NOT exit 0. | I6 | T-P13-R04 | §E P13 §4 |
| P13-R05 | MUST | `prev_hash` MUST link each receipt to its predecessor; a gap MUST be detectable. | I6 | T-P13-R05 | §E P13 §4 |
| P13-R06 | MUST | Every bound field MUST be covered by the signature: tampering with any bound field MUST fail verification. | I6 | T-P13-R06 | §E P13 §4 |
| P13-R07 | MUST | The receipt MUST contain no secret and no raw sensitive payload: references and digests only. | I6 | T-P13-R07 | §E P13 §2 |
| P13-R08 | MUST | Schema versions MUST be explicit and the verifier MUST handle each version separately; an unknown version MUST be an explicit unsupported result, never a best-effort parse. | I6 | T-P13-R08 | §E P13 §4 |
| P13-R09 | MUST | Outcome rules: `allowed_pending` before any downstream effect; `succeeded` only if `executed`; `unknown` for reconciliation; `succeeded` with `executed=false` MUST fail verification. | I6 | T-P13-R09 | §E P13 §3 |
| P13-R10 | MUST | If the sink is down, receipts MUST spool locally; if the spool is full, consequential actions MUST fail closed (reads MAY continue bounded and without receipts, as an explicit exception). | I7 | T-P13-R10 | §E P13 §5 |
| P13-R11 | MUST | Append and signing errors MUST be surfaced, never silent; a `failed` result MUST be recorded only if the append succeeds. | I6 | T-P13-R11 | §E P13 §5 |
| P13-R12 | SHOULD | A schema compatibility suite SHOULD exist and the format SHOULD be published with test vectors (P20). | I6 | T-P13-R12 | §E P13 §8 |

## P13.3 Data model

```text
Receipt
  id string            // "rcp_" + Hash(Body without id)
  schema_version int
  body ReceiptBody
  signatures []Signature  // EXCLUDED from body digest

ReceiptBody
  prev_hash | seq | fleet_id
  actor AgentRef | principal_ref
  delegation_id | chain_head
  mandate_digest | policy_digest
  envelope_digest
  approval_ref | approval_digest
  stage | provenance []
  decision | reason_code
  outcome enum   // allowed_pending | succeeded | failed | not_executed | unknown | blocked | pending_pq
  downstream_status | downstream_ref
  executed bool | agentid_mismatch *bool
  issued_at | completed_at?

AnchorStamp { head_hash, head_seq, tsa, gen_time, response }
```

## P13.4 State machines

Receipt outcome: `allowed_pending → succeeded | failed | not_executed | unknown`; `blocked` (deny) is terminal; `pending_pq` is a signature state, not an outcome: a receipt with `outcome=pending_pq` and no PQ signature verifies as `valid_primary_pq_pending`, and `AttachPQLeg` may append the late PQ signature with the receipt id/body digest unchanged. `unknown` transitions only by reconciliation. `succeeded` requires `executed=true`.

## P13.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `RC-E001` | signer down | no receipt can be minted - stated gap; target: queue unsigned decision record and sign on recovery (chain gap evident) |
| `RC-E002` | PQ signer down | `pending_pq`; never plain valid |
| `RC-E003` | sink down | spool; alert at bound |
| `RC-E004` | spool full | fail closed consequential |
| `RC-E005` | append error | surfaced; no silent drop |
| `RC-E006` | chain fork | prevented by single-writer per fleet (P12); detected if it occurs |
| `RC-E007` | tampered bound field | verification fails |

No error maps to allow.

## P13.6 Security considerations

Mitigated: agent-written receipts (receipts are minted by the PEP, not the agent), receipt tampering (signature over all bound fields), forged approval linkage (v2 fields), PQ downgrade (`pending_pq` rules), receipt replay (chain + seq).

Not mitigated: a compromised PEP signing key (P19), the signer-down gap (no receipt exists at all - stated), and the impossibility of exactly-once downstream (P12).

## P13.7 Privacy considerations

Personal data references are pseudonymous. Erasure is a tombstone that preserves the chain (P15). The body MUST NOT carry raw tool arguments, secrets, credential-bearing URLs, or free-text agent prose beyond bounded, labeled fields.

## P13.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Allow and deny each mint one receipt. | A deny path without a receipt fails. | A verdict recorded twice (duplicate) fails chain verification. |
| R02 | All bound fields present and verified. | A receipt missing approval digest fails when an approval was required. | A receipt with a mismatched principal reference fails. |
| R03 | `id` recomputes from body. | A body mutated after id assignment fails. | Key reordering does not change the id; retyped value does. |
| R04 | Dual-signed verifies as `valid`; pending verifies as `valid_primary_pq_pending`, exit 3. | A pending receipt presented as `valid` fails. | Attaching the PQ leg keeps id/body digest unchanged and then verifies. |
| R05 | Chain verifies. | A deleted receipt is detected as a gap. | Reordering two receipts fails. |
| R06 | Each bound field flipped one at a time fails. | A field excluded from the signature (e.g. outcome) passes a tamper in a wrong implementation; caught. | `agentid_mismatch` flip also fails. |
| R07 | Body contains only refs/digests. | A secret in the body fails the redaction scan. | Agent prose is bounded and labeled; unbounded text fails. |
| R08 | v1 and v2 verify separately. | Unknown version is unsupported, not parsed. | A v2 receipt claiming v1 fails. |
| R09 | `succeeded` with executed=true verifies. | `succeeded` with executed=false fails. | `allowed_pending` is never rendered as success. |
| R10 | Sink down ⇒ spool. | Spool full with a consequential action continues in a wrong implementation; caught. | Reads continue bounded but never mint a false allow receipt. |
| R11 | Append error is surfaced. | A swallowed append error fails the test. | A `failed` result without a successful append is not recorded. |
| R12 | Compatibility suite passes for both versions. | A breaking change to v1 fields fails. | A v1 verifier presented a v2 receipt refuses. |

## P13.9 Conformance profile

`agentid-conformance/P13/v1-core`: P13-R01..R11. `v1-full`: adds R12. Claiming "one receipt per decision" requires R01/R03/R06/R08; claiming "portable" additionally requires P14.

## P13.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P13-R01 | `partial` | Receipted denials ship for several paths; not every verdict path mints (receipt-mint failures remain unreceipted by necessity) (LIMITATIONS "Receipted gate denials"). |
| P13-R02 | `partial` | Several bound fields are missing or partial: approval fields, `envelope_digest` recompute, downstream reconciliation (LIMITATIONS S2-03/S2-04). |
| P13-R03 | `shipped` | `id == rcp_+Hash(Body-without-id)` is verified by `VerifyChain`+`VerifyHashes` (LIMITATIONS S2-04 closed list). |
| P13-R04 | `partial` | The PQ async pipeline ships and `pending_pq` is never plain valid (exit 3) (LIMITATIONS "PQ pending verdict"); full multi-sig + PQ key trust is not complete ("Multi-sig + PQ full" hard blocker; `DefaultPQSigner` ephemeral). |
| P13-R05 | `shipped` | Hash-chained receipts and `VerifyChain` ship (LIMITATIONS S2-04). |
| P13-R06 | `partial` | Signature coverage of all bound fields is incomplete: `approval*`, `downstream_status`, `envelope_digest` are not fully covered (LIMITATIONS S2-04 remaining). |
| P13-R07 | `partial` | Digest-only design ships, but `agentid_mismatch` and downstream fields are partial; PII retention is a Mutant M3 gate. |
| P13-R08 | `partial` | `schema_version` v2 is the chosen migration but not implemented (LIMITATION "Chosen migration"; v1/v2 verifier not complete). |
| P13-R09 | `partial` | `allowed_pending`, `succeeded`, `failed`, `not_executed`, `blocked` exist; `unknown` does not ship; `succeeded`-without-executed verifier rule exists (LIMITATIONS S2-03/S2-04). |
| P13-R10 | `partial` | Evidence sinks spool fsynced; spool-full fails closed (D5 per HLD §4.9 and LIMITATIONS framing). Reads-continue exception is stated. |
| P13-R11 | `shipped` | Append/signing errors surfaced, not silent; `failed` recorded only if append succeeds (LIMITATIONS S2-03). |
| P13-R12 | `target` | No published format + compatibility suite (Go-only; testdata vectors exist but are internal). |

## P13.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Minimal field set that lets a stranger re-derive a verdict without the mandate bundle? | Evidence/formats | P14 V3 analysis. |
| 2 | Is the receipt body canonicalized with JCS, and does the envelope share it? | Formats | P10 open q1. |
| 3 | Receipt size budget: measured 6.1-6.4 KB dual-signed / 1.6-1.9 KB primary-only (demo bundle, 2026-12-12); headroom for v2 approval fields? | Evidence | v2 prototype measurement. |
| 4 | How is `agentid_mismatch` reconciled with downstream records, and who runs reconciliation? | Evidence | Reconciliation design (P12 open q2). |

---

# P14. Anyone can verify offline, and re-derive the verdict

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
| P14-R06 | MUST | Status age MUST be reported, not assumed fresh; authority-now claims past max-age MUST be refused (P4-R08). | I6 | T-P14-R06 | §E P14 §4, §A.5 C2 |
| P14-R07 | MUST | Exit codes MUST be 0 verified, 1 invalid, 3 pending PQ, so scripts never treat a pending leg as success. | I6 | T-P14-R07 | §E P14 §3 |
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
  pq_legs {complete, pending}
  verdict  VERIFIED | VERIFIED_PRIMARY_PQ_PENDING | INVALID | UNVERIFIED
```

CLI: `agentid evidence export|verify --file B --keys K --require-anchors`; HTTP: `POST /receipts/verify`, `GET /v1/keys`.

## P14.4 State machines

Verification: `loaded → parsed → checked → rederived → reported`. Any parse or bound failure goes directly to `reported(INVALID)`. `not_checked` entries never block reaching `reported`, but they force `UNVERIFIED` (or `VERIFIED_PRIMARY_PQ_PENDING` when the only gap is the PQ leg). There is no state that upgrades `UNVERIFIED` to `VERIFIED` without additional artifacts.

## P14.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `VF-E001` | missing signer key | `not_checked` → UNVERIFIED |
| `VF-E002` | missing anchor under `--require-anchors` | INVALID |
| `VF-E003` | status stale | reported age; policy decides; no authority-now claim |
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
| R06 | Status age printed. | A verifier that assumes freshness fails. | Status now revoked: prints revocation, never plain valid. |
| R07 | Verified ⇒ 0; pending ⇒ 3. | Pending implies 0 in a wrong implementation; caught. | Scripts consuming exit codes never treat 3 as success in the test harness. |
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
| P14-R03 | `target` | Verdict re-derivation (V3) is not shipped (open question 10 in 90-CLOSING: inputs for stateful predicates). |
| P14-R04 | `partial` | Strict parsers and bounded input exist in places (`VerifyEvidenceBundle`, 1 MiB bounds on template/control-plane fetch); full bundle hardening is not evidenced. |
| P14-R05 | `shipped` | `VerifyEvidenceBundleTrustedKeys` + `--keys` ship (LIMITATIONS S2-13). |
| P14-R06 | `partial` | Time policy partial: `MaxClockSkew` not fully checked; status-age reporting is target (LIMITATION S2-18). |
| P14-R07 | `shipped` | Exit codes 0/1/3 ship; `evidence verify` exits 3 on pending PQ (LIMITATION "PQ pending verdict"). |
| P14-R08 | `partial` | Unknown version handling is not uniformly recorded; `VerifyEvidenceBundle rejects missing id` ships (S2-04). |
| P14-R09 | `partial` | Missing-key behavior is not fully recorded as UNVERIFIED across paths. |
| P14-R10 | `target` | Shared sans-IO core is proposed (A6), not shipped. |

## P14.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | What exactly is "re-derive" when the receipt does not carry every input (stateful predicates need the receipt-time snapshot)? | Evidence | Needed before claiming V3. |
| 2 | Bundle size and redaction trade-offs for a 7-year retention horizon. | Evidence | Retention pilot. |
| 3 | How are trusted keys distributed offline without a hosted dependency (release-signed key bundles)? | Trust/distribution | Key distribution design. |
| 4 | Does the verifier share a sans-IO core with the gate (A6)? | Architecture | Implementation plan (strongly recommended). |

---

# P15. Evidence has a lifecycle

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
| P15-R01 | `partial` | Evidence sinks ship (fsynced spool, webhook, object/S3 with Object Lock headers, HEC SIEM) and `provision-bucket --object-lock` creates a locked bucket (LIMITATIONS "S3 Object Lock (WORM) headers"); retention per mandate policy is partial (mandate has `evidence_retention` as a design field). |
| P15-R02 | `partial` | An erasure-planner slice plans tombstones (point file §9); full tombstone + successor re-anchor is target. |
| P15-R03 | `target` | Legal-hold manifest workflow is not recorded as shipped. |
| P15-R04 | `partial` | Evidence export ships (`evidence export --ledger`); it omits the receipt signer key, so offline verification of that export fails (LIMITATIONS "Scenario 01 validated" finding). Complete verifiable export is target. |
| P15-R05 | `partial` | Anchoring loop ships but is operator-scheduled; the demo anchor is an own mock, not an external TSA (LIMITATIONS). |
| P15-R06 | `target` | Disclosure report generator is target. |
| P15-R07 | `target` | Tombstone-enforced redaction verification is target. |
| P15-R08 | `partial` | Spool and fail-closed behavior ship per D5 framing (LIMITATIONS). |
| P15-R09 | `partial` | `VerifyAnchor` checks binding; `VerifyBucketStamp` verifies bucket stamps (LIMITATIONS "Evidence webhook + anchor CLI"); full head-mismatch coverage in bundles is partial. |

## P15.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Who runs the retention executor at the customer (platform team per founder Q&A R9)? | Operator/customer | Deployment runbook. |
| 2 | Which external TSA, and how is its root distributed and rotated offline? | Evidence/ops | TSA provisioning (roadmap open q13). |
| 3 | What is the plain-language disclosure format, and where is it delivered to the principal? | Product | Disclosure UX design. |
| 4 | Legal-hold semantics across multiple customer-controlled stores: one manifest or per-store? | Evidence/ops | Multi-store pilot. |

---

# P16. Tools are discovered and classified, not hand-mapped

**Impact:** supporting. **Invariants touched:** I7, I2.

## P16.1 Scope and conformance target

This point governs tool discovery, effect classification, registration provenance and drift. It does not govern the decision on a classified tool (P11) or the envelope (P10).

Conformers: the **gate/wrapper** (discovery at startup or on `tools/list`), the **`doctor`/classify tooling**, and the **registration store**.

## P16.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P16-R01 | MUST | Tools MUST register once per harness or gateway from MCP `tools/list`, recording a schema digest and manifest digest. | I2 | T-P16-R01 | §F P16 §2 |
| P16-R02 | MUST | Every registration MUST carry an effect class from the closed set `read, write, spend, deploy, delete, export, privilege`. | I7 | T-P16-R02 | §F P16 §3 |
| P16-R03 | MUST | An unknown effect MUST resolve to approval-required or denial, never `read`. | I7 | T-P16-R03 | §F P16 §4 |
| P16-R04 | MUST | Server-declared annotations MUST be treated as untrusted hints: they alone MUST NOT produce a `read` floor, and contradictory or malformed annotations MUST yield `side_effect` (fail closed). | I7 | T-P16-R04 | §F P16 §4 |
| P16-R05 | MUST | Behavior-derived proposals MUST be raise-only: a stage MUST NOT drop without `--confirm-lower` and a signed report. | I2 | T-P16-R05 | §F P16 §4 |
| P16-R06 | MUST | A schema change MUST re-open classification and block the tool until resolved. | I2 | T-P16-R06 | §F P16 §4 |
| P16-R07 | MUST | An explicit operator mapping MUST win over auto-discovery, and an auto-registered tool MUST NOT collide with an explicit mapping's action. | I2 | T-P16-R07 | §F P16 §4 |
| P16-R08 | MUST | Registrations and operator overrides MUST be signed data with provenance, verified before they are applied. | I2 | T-P16-R08 | §F P16 §2 |
| P16-R09 | MUST | A removed tool MUST tombstone its registration rather than being silently forgotten. | I6 | T-P16-R09 | §F P16 §4 |

## P16.3 Data model

```text
ToolRegistration
  harness_id | server | tool_name
  schema_digest | manifest_digest
  effect_class enum read|write|spend|deploy|delete|export|privilege
  source enum auto|annotation|operator|behavior
  provenance enum untrusted(server-declared)|operator-signed
  api_scopes []
  discovered_at | tombstoned_at?
  signature?
```

Classification input priority: explicit operator mapping > signed registration > behavior-derived proposal > server annotation (untrusted) > default `side_effect`.

## P16.4 State machines

Registration: `discovered → classified(source, provenance) → active`; `active → drifted` on schema digest change (blocks until reclassified); `active → tombstoned` on removal. A `drifted` tool can never be treated as `active`. A `read` floor can be reached only through behavior evidence (the shipped rule: ≥20 clean calls) or an operator-signed mapping, never by annotation alone.

## P16.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `TL-E001` | discovery unavailable | mapped tools only; unmapped consequential deny |
| `TL-E002` | contradictory/malformed annotation | `side_effect` |
| `TL-E003` | schema drift mid-session | reclassify; block pending |
| `TL-E004` | registration signature invalid | refuse apply |
| `TL-E005` | lower without signed report | refuse |
| `TL-E006` | auto/explicit collision | explicit wins by name and action |

No error maps to allow.

## P16.6 Security considerations

Mitigated: malicious MCP server lying about effects (untrusted provenance, raise-only behavior), annotation spoofing, shadow tools appearing mid-session (drift), supply-chain tool changes (digests). Not mitigated: a server whose behavior looks clean for 20 calls then turns malicious (bounded by raise-only evidence; residual risk stated), and a compromised registration store signing key (P19).

## P16.7 Privacy considerations

Tool names and schemas are metadata; schemas may reveal backend shape and are customer-confidential. Registrations MUST NOT embed credentials or full sample payloads.

## P16.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | New tool from `tools/list` registers with digests. | A tool without a schema digest is refused. | Manifest digest changes while schema digest does not: still drift. |
| R02 | Each class validates. | An out-of-set class is rejected. | A tool with mixed behavior is classified by its highest effect. |
| R03 | Unknown tool inherits `side_effect`. | A default-`read` implementation fails. | An unannotated write tool is not `read`. |
| R04 | `readOnlyHint` alone yields `read` only after the behavior floor. | A server declaring `readOnly` while receipts show a mutating method must be proposed raised; a test asserting it stays `read` must fail. | Contradictory hints (`destructiveHint` + `readOnlyHint`) ⇒ `side_effect`. |
| R05 | Raise-only proposal applies. | A lowering without `--confirm-lower` and signed report is refused. | A forged signed report fails signature verification. |
| R06 | Schema change blocks and reclassifies. | A drifted tool still executing at the old class fails. | A re-registration with the same digest is idempotent. |
| R07 | Explicit mapping wins. | Auto tool overriding the explicit action fails. | Same tool name from two servers: explicit per server wins. |
| R08 | Signed registration applies. | Unsigned/tampered registration refused. | A registration signed by an untrusted key is refused. |
| R09 | Removed tool tombstoned. | A silently forgotten tool fails the inventory check. | A tombstoned tool reappearing with the same name is a new registration, not resurrected. |

## P16.9 Conformance profile

`agentid-conformance/P16/v1-core`: P16-R01..R09 (all MUST). A deployment may claim "classified tools" only with R03/R04/R05 passing; otherwise the wording is "mapped tools".

## P16.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P16-R01 | `partial` | `doctor --discover` (offline and live stdio/HTTP) and wrap-mode auto-registration (opt-in) ship (LIMITATIONS "Discovery", "Startup auto-registration"). | 
| P16-R02 | `partial` | The effect taxonomy exists in the docs; automatic classification at registration is target (point file §9). |
| P16-R03 | `shipped` | Unannotated/contradictory/malformed tools classify `side_effect`; unknown tools deny on MCP (LIMITATIONS "Discovery"; hook mapped-or-deny). |
| P16-R04 | `shipped` | Annotations are declarations, not proof; annotation-derived stages are opt-in (`auto_register_trust_annotations`) because annotations are server-declared; default `side_effect`; `idempotentHint` never lowers (LIMITATIONS "Startup auto-registration", "Discovery"). |
| P16-R05 | `shipped` | `classify propose|sign|apply` is raise-only; lowering refused without `--confirm-lower`; signed report verified against an explicitly trusted key (LIMITATIONS "Behavior classification"). |
| P16-R06 | `partial` | `mcp_proxy.list_changed` strict invalidation and schema drift append `not_executed` (LIMITATIONS S2-16); full reclassification is partial. |
| P16-R07 | `shipped` | Explicit config mappings always win; auto entries no longer duplicate; auto cannot collide with explicit action (LIMITATIONS adversarial-review fix on wrap/registration). |
| P16-R08 | `partial` | Classification reports are signed and verified against trusted keys; a general signed registration store is target. |
| P16-R09 | `target` | Tombstoning removed tools is not recorded as shipped. |

## P16.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | What evidence raises a `read` floor (shipped: ≥20 clean calls), and should the number be configurable? | Policy/classify | Calibration from pilot receipts. |
| 2 | How is the effect taxonomy kept stable across harnesses (a tool's effect may differ by deployment)? | Policy | Cross-harness pack data. |
| 3 | Who signs operator overrides - mandate owner or security approver (HLD floor: dual control for downgrades)? | Mandate/security | Downgrade policy review. |

---

# P17. Activation reaches a real denied receipt fast

**Impact:** supporting. **Invariants touched:** I7.

## P17.1 Scope and conformance target

This point governs the first-run experience: accountless activation, doctor checks, migration dry-run, shadow bounding, and the published activation metric. It does not govern the enforcement mechanisms it exercises (P8-P14).

Conformers: the **CLI/quickstart**, **`doctor`**, **import/migration tooling**, and the **pack/template distribution**.

## P17.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P17-R01 | MUST | No account, card or hosted service MUST be needed to reach the first denied receipt. | I7 | T-P17-R01 | §F P17 §2 |
| P17-R02 | MUST | Every activation step MUST be doctor-verifiable; the effective-policy report MUST surface misspelled config keys (accepted parser debt is otherwise invisible). | I7 | T-P17-R02 | §F P17 §4 |
| P17-R03 | MUST | Migration MUST be dry-run first: import → draft → diff → apply; existing hooks/config MUST NOT be modified or removed before the diff is confirmed. | I7 | T-P17-R03 | §F P17 §4 |
| P17-R04 | MUST | Enforcement MUST begin only after a shadow window (bounded per P8-R06) or an explicit operator choice, and the mode MUST be visible in the receipt. | I7 | T-P17-R04 | §F P17 §4 |
| P17-R05 | MUST | The published activation metric MUST be time-to-first-denied-receipt, measured in a fresh environment, with machine, date and method stated. | I7 | T-P17-R05 | §F P17 §2 |
| P17-R06 | MUST | Production MUST refuse dev keys and dev attestors (P6-R01, P8-R04). | I3 | T-P17-R06 | §F P17 §6 |
| P17-R07 | MUST | `doctor` MUST fail, listing each item, when the config has a bad key, no delegation, or no downstream credential. | I7 | T-P17-R07 | §F P17 §7 |
| P17-R08 | SHOULD | Each harness SHOULD need at most one paste-in config, and the documented sequence SHOULD reach a denied over-cap call plus an offline-verified bundle locally. | I7 | T-P17-R08 | §F P17 §2 |

## P17.3 Data model

Commands (normative surface): `agentid quickstart`; `mint-dev --out DIR`; `config check --file`; `doctor [--config|--import|--import-mcp|--import-matrix|--discover|--discover-live]`; `wrap --config -- CMD`; `template fetch --url --trusted-signer`; `pack fetch --control-plane`; `hook-serve`.

Activation record (published metric): `{start_time, environment (fresh container/machine), steps, first_denied_receipt_id, end_time, elapsed, method}`.

## P17.4 State machines

Activation: `installed → configured → doctor_clean → shadow (bounded) → enforced`, with `enforced → shadow` only by explicit operator action with a receipt. `doctor_clean` is invalidated by any config change. A migration is `imported → drafted → diffed → applied`; `applied` requires a confirmed diff.

## P17.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `AC-E001` | bad config key | doctor fails with the key surfaced |
| `AC-E002` | no delegation | doctor fails |
| `AC-E003` | no downstream credential | doctor fails with the exact missing item |
| `AC-E004` | harness descriptor mismatch | import matrix reports, keeps drafts |
| `AC-E005` | existing hooks conflict | dry-run diff; never auto-remove |
| `AC-E006` | production with dev key/attestor | refuse to start |

No error maps to allow.

## P17.6 Security considerations

Mitigated: insecure defaults (dev keys labeled and rejected in production), copied configs with secrets (secret scanning of imports), migration replacing a working guard (dry-run + confirmation). Not mitigated: a user who pastes a config without reading the diff (the diff is the control), and network unavailability for template fetch (degrades, local path still works).

## P17.7 Privacy considerations

`doctor` reports credential environment variable **names**, never values. Activation records contain no customer content. Published metrics contain machine/method, not user identity.

## P17.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Fresh container: documented sequence reaches a denied receipt with no account/network dependency beyond local install. | A flow requiring a hosted login fails the test. | Offline (no network) local path still yields a denied receipt. |
| R02 | Doctor passes a good config. | Misspelled key yields an effective-policy warning/failure. | A key that parses but has no effect is visible in the effective-policy output. |
| R03 | Import → diff → apply. | Applying before confirming the diff modifies the config; test fails. | Existing hooks are never auto-removed, even when "obsolete". |
| R04 | Shadow then enforce. | Enforce without shadow or explicit choice fails. | Receipt in shadow mode is labeled; a shadow verdict is never persisted as allow (P11). |
| R05 | Metric published with method. | An unpublished metric fails the claim gate (P21). | Re-measured on another machine, the old number is not reused. |
| R06 | Production with real keys starts. | Production with dev key refuses. | A dev key relabeled as external is still rejected (key kind, not label). |
| R07 | Doctor catches each of the three failures. | A doctor that passes with no downstream credential fails. | Multiple failures are all listed, not just the first. |
| R08 | One paste-in config works. | A harness needing three separate files fails the SHOULD with a documented deviation. | Offline verify of the produced bundle succeeds. |

## P17.9 Conformance profile

`agentid-conformance/P17/v1-core`: P17-R01..R07. `v1-full`: adds R08. Any "minutes-to-value" claim requires R05 (published measurement) and P21.

## P17.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P17-R01 | `partial` | Accountless local activation exists via `mint-dev`, `config check`, `doctor`, `wrap`, `hook-serve` (LIMITATIONS). A one-command quickstart is target. |
| P17-R02 | `partial` | `doctor` reports wiring and warns; misspelled keys are silently ignored by the permissive parser (LIMITATIONS "Hook mapped-or-deny": accepted debt) with doctor as the mitigation. |
| P17-R03 | `partial` | Import matrix writes dry-run drafts and keeps them on conflict (LIMITATIONS "Harness import matrix"); full diff-and-confirm apply for every descriptor is target. |
| P17-R04 | `partial` | Shadow exists (LIMITATIONS F3); the bounded-shadow rule is design (C1). |
| P17-R05 | `target` | The metric is not published (point file §9). |
| P17-R06 | `shipped` | Production rejects `*DevSigner` (LIMITATIONS F1). Dev attestor rejection is target (P6-R01). |
| P17-R07 | `shipped` | `doctor` validates config and reports credential-env presence by name only (LIMITATIONS "Doctor MVP"). |
| P17-R08 | `partial` | Per-harness setup is process-local (roadmap C6/C8) (point file §9). |

## P17.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | What is the exact measured time-to-first-denied-receipt today, and on which machine? | Product/devrel | A fresh-environment run with the published method. |
| 2 | Which pack is the first pack (coding agent with repo credentials? support refund?)? The founder Q&A locks the wedge to coding/ops agents with production credentials. | Product | Wedge decision. |
| 3 | Is npm launcher/Homebrew/container the primary install? (Homebrew tap exists; npm unpublished; container exists.) | Distribution | Release-channel decision. |

---

# P18. Operations are bounded and fail closed

**Impact:** supporting. **Invariants touched:** I7, I1.

## P18.1 Scope and conformance target

This point governs operational behavior: latency budgets, HA, overload, DoS bounds, upgrades, metrics, and the error-budget policy. It does not govern security internals (P19).

Conformers: the **deployment** (operator), the **gate** (shedding, metrics), and the **release engineering** (upgrade path).

## P18.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P18-R01 | MUST | The gate MUST fail closed on policy or status unavailability. | I7 | T-P18-R01 | §F P18 §4 |
| P18-R02 | MUST | The deny-path p95 MUST stay within the local budget (target < 25 ms), and the allow path MUST report downstream time separately, never hidden. | I1 | T-P18-R02 | §F P18 §4 |
| P18-R03 | MUST | Under overload the gate MUST shed load as explicit denials, never as allows. | I7 | T-P18-R03 | §F P18 §4 |
| P18-R04 | MUST | The decision path MUST be horizontally replicable: stateless except through shared stores. | I1 | T-P18-R04 | §F P18 §4 |
| P18-R05 | MUST | An upgrade MUST NOT run two incompatible receipt/format versions without an explicit migration. | I6 | T-P18-R05 | §F P18 §4 |
| P18-R06 | MUST | A broker outage MUST deny or queue per declared policy and MUST NEVER silently allow. | I7 | T-P18-R06 | §F P18 §5 |
| P18-R07 | MUST | A metrics/observability outage MUST NOT change decisions. | I1 | T-P18-R07 | §F P18 §5 |
| P18-R08 | MUST | The gate MUST bound request size, enforce timeouts, and apply rate limits. | I1 | T-P18-R08 | §F P18 §2 |
| P18-R09 | SHOULD | An error-budget policy (target 99.9%/month per replica set) SHOULD exist, and burning it SHOULD pause shadow→enforce promotions. | I1 | T-P18-R09 | §F P18 §2 |
| P18-R10 | SHOULD | The gate SHOULD emit OTel-compatible spans and metrics bound to receipt ids. | I6 | T-P18-R10 | §F P18 §3 |

## P18.3 Data model

Metrics: decision latency histogram by outcome; deny-reason counts; approval latency; paging rate; spool depth; sink lag; anchor staleness; classification drift. `otel_endpoint` OTLP spans bound to receipt ids. Endpoints: `/healthz`, `/metrics` when mounted. Config: timeouts, max request bytes, rate limits.

## P18.4 State machines

Deployment: `single-node → HA` (stateless replicas + shared durable stores); `healthy → degraded` (store partition: bounded-staleness decisions per TTL, then deny) `→ unavailable` (deny/queue per policy). Promotion: `shadow → enforce` gated by error budget; `enforce → shadow` on budget burn or explicit operator action, with a receipt.

## P18.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `OP-E001` | policy/status unavailable | deny |
| `OP-E002` | overload | explicit denial + backpressure |
| `OP-E003` | downstream slow | timeout → `unknown`; separate latency line |
| `OP-E004` | store partition | bounded staleness then deny |
| `OP-E005` | metrics endpoint down | decisions unaffected |
| `OP-E006` | incompatible version during upgrade | refuse; require migration |
| `OP-E007` | broker down | deny or queue per policy |

No error maps to allow.

## P18.6 Security considerations

Mitigated: DoS of the gate as a way to force fail-open pressure (fail closed under pressure), metric leakage (hashed ids, no payloads), resource exhaustion (bounds). Not mitigated: a full outage stops agent work (that is the intended fail-closed consequence), and a compromised host (P19).

## P18.7 Privacy considerations

Spans carry receipt ids and reason codes, not payloads. Metrics MUST NOT contain secrets or personal data; actor identifiers are hashed or pseudonymous.

## P18.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Policy down ⇒ deny with receipt. | A policy-down allow fails. | Status down and policy up: write denied. |
| R02 | Benchgate deny p95 within budget (measured artifact: p95 8.4 ms, n=200, one laptop, 2026-12-12). | A regression above budget fails the benchmark gate. | Allow path latency is reported with downstream time, not merged into the deny number. |
| R03 | Overload produces explicit denials. | A test that observes any allow under overload fails. | Shedding does not drop receipts for the denials it issues. |
| R04 | Two replicas behind a shared store decide consistently. | Replica-local state changing a verdict fails. | A replica restart does not change a verdict for the same inputs. |
| R05 | Upgrade with migration verifies old and new receipts. | An upgrade running two incompatible versions without migration fails. | A v1 verifier receiving v2 refuses (P14-R08). |
| R06 | Broker down ⇒ no downstream calls. | Broker-down allow fails. | Queued requests execute after restart only if still valid (expiry checked). |
| R07 | Metrics down: decisions unchanged. | A metrics failure changing a verdict fails. | Blocking on metrics emission is a bug; async best-effort is required. |
| R08 | Oversized request rejected. | Unbounded read fails. | Slowloris-style timeouts are enforced. |
| R09 | Budget policy pauses promotion. | Promotion during budget burn fails. | Manual override requires a receipt and is labeled. |
| R10 | Spans carry receipt ids. | Spans with payloads fail the privacy check. | OTel endpoint down does not affect decisions (ties R07). |

## P18.9 Conformance profile

`agentid-conformance/P18/v1-core`: P18-R01..R08. `v1-full`: adds R09, R10. Any "HA" claim requires R04 plus a shared store; otherwise the wording is "single-node".

## P18.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P18-R01 | `partial` | Fail-closed on policy unavailable ships (LIMITATIONS F1 scope; control-plane client MaxAge). |
| P18-R02 | `partial` | Local deny path measured p95 8.4 ms (n=200, 10 warm-ups excluded, nearest-rank, loopback, AMD Ryzen 3 3250U laptop, 2026-12-12; artifact `intent-work/agentid-page-revamp/benchmark-2026-12-12/`); the allow-path budget is TBD-with-owner (90-CLOSING open q8). Not a production-signer benchmark. |
| P18-R03 | `target` | Load-shedding with explicit denials is not recorded. |
| P18-R04 | `target` | HA is target (point file §9). |
| P18-R05 | `partial` | `schema_version` migration is chosen but not implemented (LIMITATIONS "Chosen migration"); verifier handles versions partially. |
| P18-R06 | `partial` | Broker-down behavior is fail-closed by construction on wrapped paths; queueing is target. |
| P18-R07 | `partial` | OTel emission is async best-effort and failures never affect decisions (LIMITATIONS "OTel emission") - this one is essentially honored; broader metrics outage behavior is not tested. |
| P18-R08 | `partial` | Some bounds exist (1 MiB fetch bounds, timeouts in fetch/TSA/signer-command); DoS model is an open question. |
| P18-R09 | `target` | Error budget policy is design. |
| P18-R10 | `partial` | Opt-in OTel OTLP spans ship; span schema is DEVELOPMENT status (LIMITATIONS "OTel emission"). |

## P18.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Downstream-included allow-path latency budget and harness? | Evidence-plane | Needed before roadmap step 5. |
| 2 | Which HA store backs the chain append (single-writer vs CAS)? | Gate/persistence | HA design. |
| 3 | DoS model (request size, concurrency, auth)? | Security/platform | Threat model update (P19). |

---

# P19. The broker is the most privileged component

**Impact:** supporting. **Invariants touched:** I3, I5, I6.

## P19.1 Scope and conformance target

This point governs the broker's own security posture: key custody, least privilege, release integrity, the threat model, and the three mutants. It does not govern downstream authorization logic (P8-P12).

Conformers: the **broker/gate**, **release engineering**, **key custody operations**, and the **mutant harness**.

## P19.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P19-R01 | MUST | Production MUST reject dev signers and dev attestors. | I3 | T-P19-R01 | §F P19 §4 |
| P19-R02 | MUST | Under KMS/HSM custody no private key MUST enter the broker process. | I5 | T-P19-R02 | §F P19 §4 |
| P19-R03 | MUST | A broker compromise MUST have a blast radius ≤ live leases (minutes), and past evidence MUST remain verifiable offline against published keys. | I3 | T-P19-R03 | §F P19 §4 |
| P19-R04 | MUST | Releases MUST be signed and an SBOM MUST be published. | I6 | T-P19-R04 | §F P19 §4 |
| P19-R05 | MUST | The three mutants (M1 credential leakage, M2 audit reconstruction, M3 right to be forgotten) MUST pass before any enforcement deployment, and the mutant suite MUST be able to fail on a deliberately vulnerable build (positive control). | I6 | T-P19-R05 | §F P19 §7 |
| P19-R06 | MUST | The threat model MUST cover a compromised agent, a compromised approver, a compromised broker, collusion, replay, downgrade, and prompt injection inside the approval context. | I3 | T-P19-R06 | §F P19 §2 |
| P19-R07 | MUST | The signature algorithm MUST be fixed per kid, with pinned digests and monotonic versions; an algorithm change MUST be a new kid, never a reinterpretation. | I3 | T-P19-R07 | §F P19 §5 |
| P19-R08 | MUST | The broker MUST hold no broader downstream credential than the mandate needs (least privilege for itself). | I5 | T-P19-R08 | §F P19 §2 |
| P19-R09 | SHOULD | A per-customer key-separation option SHOULD exist (tenant-scoped signatures or per-customer keys). | I5 | T-P19-R09 | §F P19 §8 |
| P19-R10 | MUST | Broker logs MUST redact secrets and evidence MUST hold references, not payloads. | I5 | T-P19-R10 | §F P19 §6 |

## P19.3 Data model

Config (mutually exclusive signer sources): `signer_key | signer_kms_provider=awskms|gcpkms | signer_command*`. Rotation: `rotate request|approve|status`. Release artifacts: per-platform binaries, SHA256SUMS, cosign bundle, SBOM, provenance. Mutant harness: M1/M2/M3 with exit conditions defined in the threat model.

## P19.4 State machines

Key: `active → retiring` (overlap window) `→ retired`; `retired` keys verify only inside the overlap (P4-R05). Broker incident: `compromised → contained` (revoke leases, rotate keys) `→ recovered`; past receipts stay verifiable throughout. Release: `built → signed → published`; unsigned artifacts are never `published`.

## P19.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `BR-E001` | dev signer/attestor in production | refuse to start |
| `BR-E002` | private key material in process under KMS/HSM | refuse |
| `BR-E003` | unsigned/tampered release | install path rejects |
| `BR-E004` | kid/alg mismatch | reject signature |
| `BR-E005` | mutant fails | block enforcement deployment |
| `BR-E006` | secret in log | incident; redaction test fails |

No error maps to allow.

## P19.6 Security considerations

Trust boundaries (from the threat model): Zone 0 is attacker-controlled by design; the broker is trusted but compromise-contained; approval channels are semi-trusted. Collusion between approver and agent is bounded by dual control with distinct keys and roles, and still bounded by the mandate. A broker compromise cannot rewrite past evidence that has been anchored and exported, and cannot extend leases beyond TTL.

Not mitigated: root compromise of the customer's host (customer trust root), a compromised IdP, and a supply-chain compromise that defeats cosign verification (reproducible builds are a target).

## P19.7 Privacy considerations

Broker logs redact secrets; evidence holds references. Mutant M3 (right to be forgotten) is the privacy gate: erasure must preserve the chain (P15). Key material never appears in evidence.

## P19.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Production starts with external signer/attestor. | `DevSigner` in production refuses to start (existing test `TestDevKeysFailClosedInProduction`). | A dev key wrapped inside `RotatingSigner` is still rejected. |
| R02 | KMS signer signs; no key in process. | A file key present alongside KMS config fails (mutual exclusion). | Process memory scan finds no private key (test artifact). |
| R03 | After compromise simulation, past receipts verify. | A design where past receipts need the compromised key fails. | New authority stops: leases revoked. |
| R04 | Cosign-verified release installs. | Unsigned release rejected by the documented install path. | A tampered binary with a valid signature for another artifact fails digest check. |
| R05 | Mutants pass on the built system. | The same mutants fail on a deliberately vulnerable build. | A mutant harness that always passes (no positive control) is rejected. |
| R06 | Threat-model sections exist and map to tests. | A missing threat row fails the matrix check. | A threat with no mitigation is marked accepted with reason. |
| R07 | ES256 kid verifies. | Same kid presented with an ML-DSA algorithm is rejected. | Downgrade to a weaker alg under an old kid fails. |
| R08 | Broker's credential scope equals mandate need. | A broader static key held unnecessarily is reported. | A downstream credential for a system not in the mandate is refused. |
| R09 | Per-customer keys verify. | Shared-key tenant can verify another's receipt only if the format allows it - test asserts isolation. | Cross-tenant receipt fails. |
| R10 | Logs redacted. | A secret in a log fails. | Evidence payload scan finds no raw customer content. |

## P19.9 Conformance profile

`agentid-conformance/P19/v1-core`: P19-R01..R08, R10. `v1-full`: adds R09. An enforcement deployment requires R05 (mutants). No certification is claimed or implied by conformance.

## P19.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P19-R01 | `partial` | Production rejects `*DevSigner` (LIMITATIONS F1); dev attestor rejection is target (P6-R01). |
| P19-R02 | `partial` | KMS custody ships (AWS/GCP KMS, PKCS#11 helper via `signer_command`) (LIMITATIONS 2026-12-13 bullets); `ExternalSigner` is not proven KMS/HSM, and no full key-custody proof is recorded. |
| P19-R03 | `partial` | Lease TTL bounds blast radius (1m/5m leases); offline evidence verification ships; a full compromise-containment exercise is not recorded. |
| P19-R04 | `shipped` | v0.4.0 release SHA256SUMS cosign Verified OK; the workflow emits SBOM/provenance (LIMITATIONS v0.4.0 release). |
| P19-R05 | `target` | The three mutants are specified in the agent-identity threat model; no executed mutant evidence is recorded in agentid-core's limitations ledger (point file §9). |
| P19-R06 | `partial` | A threat model exists in agent-identity; coverage of all listed threats is partial. |
| P19-R07 | `partial` | Algorithm labels are checked (`VerifyReceiptExternal` checks `signature_alg` - LIMITATIONS S2-04); fixed-per-kid is not fully enforced. |
| P19-R08 | `partial` | Provider ladder and least-privilege design exist; enforcement is not proven. |
| P19-R09 | `target` | Per-customer key separation is an open question. |
| P19-R10 | `partial` | Redaction exists; a full evidence payload scan is not recorded. |

## P19.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Per-customer key separation: shared keys with tenant-scoped signatures vs per-customer keys? | Security/ops | Key-management design review. |
| 2 | Who operates the root of trust for self-hosted deployments, and how are keys handed over? | Security/ops | Deployment runbook. |
| 3 | What is the reproducible-build bar we publish? | Release engineering | Reproducible-build spike. |

---

# P20. Interoperability is the point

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
| P20-R02 | `partial` | `testdata/vectors` exist internally (LIMITATIONS S2-04 mentions regen); language-neutral published vectors are target. |
| P20-R03 | `target` | The companion agent-identity standards matrix exists, but it is outside this repo's today ledger (LIMITATIONS/HLD §9), so no today label is claimed; core-repo conformance documentation refresh is target. |
| P20-R04 | `shipped` | Offline verification requires no hosted service (LIMITATIONS S2-12/S2-13; MANIFESTO's I6). |
| P20-R05 | `target` | No public conformance claims with vectors exist. |
| P20-R06 | `partial` | Versioned schemas exist; v1/v2 verifier separate handling is partial (LIMITATIONS "Chosen migration"). |
| P20-R07 | `partial` | CLI-first product; the princple is not mechanically enforced. |
| P20-R08 | `partial` | Statuses are honest in the matrix; cross-repo consistency is partial. |

## P20.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Do we publish a conformance badge/checklist (CATEGORY §3 names it as a moat mechanism)? | Product | Distribution decision. |
| 2 | Which OAuth pieces are worth shipping vs left to the customer's IdP? | Standards/broker | Interop review. |
| 3 | NGAC usage remains cited-not-verified while ANSI/INCITS 499-2013 is paywalled - does this design rely on NGAC? (It does not; noted.) | Standards | None needed; recorded. |

---

# P21. Claims never exceed proof

**Impact:** supporting. **Invariants touched:** I7.

## P21.1 Scope and conformance target

This point governs public and internal claims, their labels, their checks, and the gates that pin honesty phrases. It does not govern whether a mechanism works (the other points do).

Conformers: everyone who writes a claim: docs, site copy, release notes, issue comments, pitch material.

## P21.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P21-R01 | MUST | Every public claim MUST carry a today/target split and a check (test, gate, or cited artifact). | I7 | T-P21-R01 | §F P21 §4 |
| P21-R02 | MUST | No certification, customer or endorsement claim may be made that is not true; none may be implied. | I7 | T-P21-R02 | §F P21 §2 |
| P21-R03 | MUST | Honesty phrases MUST be pinned by executable tests so copy edits cannot drift them. | I7 | T-P21-R03 | §F P21 §4 |
| P21-R04 | MUST | `docs/LIMITATIONS.md` MUST be updated every task and the claims gate MUST stay green. | I7 | T-P21-R04 | §F P21 §4 |
| P21-R05 | MUST | Banned vocabulary (certification claims, unqualified "SOC 2 compliant", "tamper-proof") MUST never ship. | I7 | T-P21-R05 | §F P21 §4 |
| P21-R06 | MUST | Wherever a gate PASS is cited, it MUST be stated that this is vocabulary compliance, not honesty proof. | I7 | T-P21-R06 | §F P21 §4 |
| P21-R07 | MUST | A benchmark or performance number MUST carry its method and denominator (machine, n, date, warm-ups, measurement type) or MUST NOT be cited. | I7 | T-P21-R07 | §F P21 §7 |
| P21-R08 | SHOULD | A claims register SHOULD exist for the current public surface, linked from one indexed home. | I7 | T-P21-R08 | §F P21 §3 |

## P21.3 Data model

`docs/reference/claims-register.md`; `scripts/check-claims.sh` (vocabulary gate); `scripts/check-limitations.sh`; `scripts/require-limitations-update.sh`; `.githooks/pre-commit`; pinned honesty tests (e.g. `playground/.../ux-regressions.test.ts`). Claim record: `{claim text, today/target label, check (test id | gate | artifact path), owner}`.

## P21.4 State machines

Claim: `draft → labeled → checked → published`; `published → stale` when the underlying evidence changes (new LIMITATIONS entry) and must be re-labeled before re-publication. A claim with no check is `unverifiable` and MUST NOT be published.

## P21.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `CL-E001` | claim drift in new copy | pinned test fails; gate fails |
| `CL-E002` | banned vocabulary | gate fails |
| `CL-E003` | unlabeled target claim | review fails |
| `CL-E004` | number without method | docs review fails |
| `CL-E005` | LIMITATIONS stale | `require-limitations-update` fails |

No error maps to allow (in this case: to publish).

## P21.6 Security considerations

Threats are reputational and legal rather than cryptographic: overstated compliance, implied customer endorsement, unverified benchmark numbers, leaked customer details in claims. Answers: labeled targets, sourced numbers with denominators, no customer names without permission, gates that pin wording. A gate pass can never prove semantic honesty - human and adversarial review remain.

## P21.7 Privacy considerations

Claims MUST NOT leak customer details, deployment identifiers, or personal data. Benchmark artifacts cited by claims must be redacted consistently with P15.

## P21.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Every claim in the register has a label and check. | A claim without a today/target label fails review. | A "shipped" label contradicted by LIMITATIONS fails. |
| R02 | No certification claims; honest wording passes. | A fixture claiming "SOC 2 certified" fails the gate. | An implied endorsement ("used by industry leaders") with no customer fails review. |
| R03 | Pinned phrase tests pass on current copy. | Changing a pinned phrase without changing the test fails. | A reworded sentence that weakens a qualifier (drops "routed paths only") fails. |
| R04 | LIMITATIONS updated for the change. | Missing update fails pre-commit. | An update that drops a required honesty bullet fails `check-limitations`. |
| R05 | Clean docs pass. | "tamper-proof" fails the gate. | Homoglyph or hyphenation trick ("tamper‑proof" with a non-ASCII hyphen) is caught or fails review. |
| R06 | Gate citation includes the caveat. | Citing "gate green" as proof of honesty fails review. | A green gate on semantically false copy is caught by adversarial review (recorded as the gate's limit). |
| R07 | p95 8.4 ms cited with n=200, machine, date. | Citing "single-digit ms" without method fails. | Reusing the number for a different harness fails. |
| R08 | Register exists and is indexed. | A claim outside the register fails review. | Register entry pointing at a dead check fails CI. |

## P21.9 Conformance profile

`agentid-conformance/P21/v1-core`: P21-R01..R07. `v1-full`: adds R08. Any "honest" or "verified claims" claim requires R01/R03/R05 and the acknowledgment of R06.

## P21.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P21-R01 | `partial` | Today/target labeling is reviewer-checked, not gate-checked (LIMITATIONS: shipped/target labeling in these docs is reviewer-checked, not gate-checked). |
| P21-R02 | `partial` | Canonical rows live in specs/P21-claim-discipline.md (Rev 2026-12-26): gate green repo-wide with anchored patterns + homoglyph folding; implied-endorsement review remains human. This snapshot row is superseded by that Rev. |
| P21-R03 | `partial` | Some honesty phrases are pinned (playground `ux-regressions.test.ts`, 24/24 tests pass per LIMITATIONS); coverage of all phrases is partial. |
| P21-R04 | `shipped` | LIMITATIONS is enforced by `check-limitations.sh` + `require-limitations-update.sh` + pre-commit (LIMITATIONS header); the claims gate stays green. |
| P21-R05 | `shipped` | `scripts/check-claims.sh` enforces banned vocabulary (LIMITATIONS "Honesty"). |
| P21-R06 | `partial` | The caveat is documented in places (LIMITATIONS 2026-12-12 design-agent pass: the gate enforces banned vocabulary only); consistency is reviewer-checked. |
| P21-R07 | `partial` | The benchmark line carries its method (LIMITATIONS measured-line bullet); as a gate, not enforced. |
| P21-R08 | `partial` | `docs/reference/claims-register.md` exists (cited by LIMITATIONS "Honesty"); currency is partial. |

## P21.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | How do we test semantic overclaim, not just vocabulary? (A reviewer checklist is the current answer.) | Product/docs | Adversarial-review data across releases. |
| 2 | Does every receipt/evidence claim link to a LIMITATIONS entry? | Docs | Claims-register audit. |

---

# §S. Closing

## S.1 Cross-point conflicts and their resolutions

Inherited from the design frame (`00-FRAME.md §A.5`), each now carrying the spec requirement that resolves it:

| ID | Conflict | Resolution in this spec |
|---|---|---|
| **C1** | Non-bypassability (I1) vs shadow-first rollout | Path property is binary and prior (P8-R01); shadow is an enforcement level inside a covered path, time-boxed, advisory, and forbidden on irreversible classes (P8-R06, P17-R04). Shipped shadow is looser (LIMITATIONS F3); the spec rule is `target` and labeled so. |
| **C2** | Instant revocation (P4) vs offline verification (P14, I6) | Two separate claims, never merged: online current authority bounded by bundle TTL + status max-age + skew (P4-R02/R03); offline historical validity with reported status age and `VALID_AT_DECISION_TIME` past max-age (P4-R08, P14-R06). "Instant" means next call within the declared bound. |
| **C3** | Approval experience vs "no approval UI" | The product surface is the signed approval artifact and its binding contract (P7-R01..R09); channel adapters deliver it. A minimal authenticated review endpoint is a fallback, never a console. |
| **C4** | One mandate object vs projections and the legacy three-file config | Mandate is the sole source; projections are ⊆ and carry the mandate digest + provenance index (P1-R09); legacy config is import-only (P1-R14). |
| **C5** | Custody vs static-key-only downstreams and host-level bypass | Broker holds/injects static keys and never claims downstream-enforced scope (P9-R05); non-bypassability is graded and claimed only where the coverage predicate holds (P8-R01/R02). |

Spec-level conflicts found while deriving the rules:

| ID | Conflict | Resolution |
|---|---|---|
| **SC-1** | VISION §0 says "six invariants" but enumerates seven (I1-I7); the MANIFESTO lists six must-haves. | The enumeration is normative: seven invariants I1-I7 are used throughout. The MANIFESTO's six must-haves map onto them: custody = I5; external enforcement = I1 + I3; the rest one-to-one. Recorded in §0.3. |
| **SC-2** | The receipt body digest includes `issued_at` (evidentiary time), while the bundle digest must exclude `issued_at` and signatures. | They are different objects with different purposes: the bundle digest identifies *policy content* (P1-R06), the receipt body digest identifies *the decision record including when it was made* (P10-R05, P13-R03). Both rules coexist and a test pins each direction. |
| **SC-3** | LIMITATIONS F2 records that replay namespaces are separate (in-memory ledger, `O_EXCL` markers, SQLite approval store), while P12 requires atomic consumption before the effect. | The spec does not mandate one store; it mandates per-key atomicity, the ordering intent → consume → execute → append, and ancestor-atomic budget reservation in one transaction (P12-R01/R04, P2-R05). Separate namespaces are permitted only if each key's reserve is atomic and the ordering holds; a nil store for consequential production paths is forbidden (P12-R08). Today's separate-store fact is labeled in P12 §10. |
| **SC-4** | Shipped shadow forwards denied non-S2-01 actions (LIMITATIONS F3), while P8-R06 forbids shadow on uncovered paths and irreversible classes. | The spec is deliberately stricter than shipped behavior. P8-R06 is labeled `partial`/design in P8 §10; no today claim is made for the bound. |
| **SC-5** | P14 requires re-deriving the verdict, but receipts do not carry every input a stateful predicate needs (open question). | Re-derivation is normative only over inputs recorded in the bundle. An input that is needed but absent is `not_checked` with a reason and can never yield VERIFIED (P14-R02/R03/R09). Claiming full re-derivation ("P14 V3") waits for the input-set question. |
| **SC-6** | A path can be G1 (custody) while an operator claims "non-bypassable". | The coverage predicate requires NoAlternateCredential and ConfigIntegrity as well as Custody (P8-R01). G1 alone permits only "custody", never I1 (P8-R02). |
| **SC-7** | P2-R03 states `cosign_above` child threshold ≥ parent threshold; a reader may think a higher threshold is a *wider* grant. | A higher co-sign threshold adds approval obligations, so it is narrower. The rule direction is stated with that rationale, and a vector pins both directions (T-P2-R03). |
| **SC-8** | VISION P3 says "cross-language vectors pass" while the founder directed Go-only (R38). | Vectors are language-neutral test data any future implementation can consume (P3-R10, P20-R02). No second-language verifier is claimed today. |

## S.2 Requirement coverage counts

Counted from the requirement tables in this document (zero MAY):

| Point | MUST | SHOULD | MAY | Total |
|---|---|---|---|---|
| P1 | 13 | 1 | 0 | 14 |
| P2 | 10 | 1 | 0 | 11 |
| P3 | 9 | 1 | 0 | 10 |
| P4 | 10 | 1 | 0 | 11 |
| P5 | 7 | 0 | 0 | 7 |
| P6 | 5 | 1 | 0 | 6 |
| P7 | 9 | 1 | 0 | 10 |
| P8 | 10 | 1 | 0 | 11 |
| P9 | 10 | 1 | 0 | 11 |
| P10 | 10 | 1 | 0 | 11 |
| P11 | 11 | 0 | 0 | 11 |
| P12 | 9 | 1 | 0 | 10 |
| P13 | 11 | 1 | 0 | 12 |
| P14 | 9 | 1 | 0 | 10 |
| P15 | 9 | 0 | 0 | 9 |
| P16 | 9 | 0 | 0 | 9 |
| P17 | 7 | 1 | 0 | 8 |
| P18 | 8 | 2 | 0 | 10 |
| P19 | 9 | 1 | 0 | 10 |
| P20 | 8 | 0 | 0 | 8 |
| P21 | 7 | 1 | 0 | 8 |
| **Total** | **190** | **17** | **0** | **207** |

Every MUST carries at least one positive test ID and one negative control in its point's §8 table. All 21 points are complete against the 11-section template; none is a stub.

## S.3 ADR register for this specification

These are decisions this spec makes that the design did not already pin. Each follows: decision - alternatives - consequences - confidence - reversibility - reevaluation trigger. They extend the design's A1-A8 (`90-CLOSING.md §G.2`), which are adopted as normative inputs.

- **SP-1 - Seven invariants.** Use I1-I7 as enumerated, despite VISION's "six". *Alternatives:* merge two invariants to make six (loses I5 or I6 as first-class). *Consequences:* stable mapping for every requirement. *Confidence:* high. *Reversibility:* one-way (IDs appear in requirements). *Reevaluate:* never; a later change is a MAJOR spec version.
- **SP-2 - Requirement ID permanence and conformance levels.** IDs never reused; `v1-core`/`v1-full` per point. *Alternatives:* renumber on each edit (untraceable evidence). *Consequences:* stable evidence references across versions. *Confidence:* high. *Reversibility:* one-way. *Reevaluate:* if a second conformance body wants a different scheme.
- **SP-3 - Design reference form.** `DESIGN §X P# §n` rather than line numbers. *Alternatives:* line numbers (rot on every edit). *Consequences:* stable references. *Confidence:* high. *Reversibility:* two-way. *Reevaluate:* if DESIGN is split.
- **SP-4 - Today labels only from LIMITATIONS.** Anything not sourced there is `target`. *Alternatives:* trust README or code comments. *Consequences:* conservative labels, some real capability labeled target. *Confidence:* high. *Reversibility:* two-way (relabel with evidence). *Reevaluate:* each time LIMITATIONS is updated.
- **SP-5 - Bounded re-derivation.** Re-derivation applies only to recorded inputs; missing inputs force `not_checked`/UNVERIFIED. *Alternatives:* require the full snapshot (larger bundles) or allow assumption (dishonest). *Consequences:* V3 claims are conditional. *Confidence:* medium. *Reversibility:* two-way (extend the bundle). *Reevaluate:* when the stateful-predicate input set is settled.
- **SP-6 - Shadow bounds are normative ahead of implementation.** P8-R06 stands even though shipped shadow is looser. *Alternatives:* codify shipped behavior (makes I1 a slogan). *Consequences:* a gap labeled partial until implemented. *Confidence:* medium-high. *Reversibility:* one-way once externally cited. *Reevaluate:* on denial-data evidence that the bound loses measurement value.
- **SP-7 - No exactly-once claim as a requirement.** P12-R06 makes the *absence* of the claim normative: at-most-once authorization only. *Alternatives:* claim exactly-once with reconciliation caveat (dishonest, unprovable). *Consequences:* `unknown` is a permanent first-class outcome. *Confidence:* high. *Reversibility:* one-way. *Reevaluate:* never; extend reconciliation instead.
- **SP-8 - Conformance claims must publish vectors.** A claim names spec version, point, level, per-requirement evidence, and its today/target labels. *Alternatives:* badge-only claims (unfalsifiable). *Consequences:* more work per claim, less overclaiming. *Confidence:* high. *Reversibility:* two-way. *Reevaluate:* if an external conformance program defines a stricter format.

## S.4 Consolidated open questions with owners

Cross-point questions (duplicates from per-point lists are merged; each point's own list remains authoritative there):

| # | Question | Owner | Needed before |
|---|---|---|---|
| 1 | Canonical form contract: JCS vs custom typed form (a one-way door like D6)? | Evidence/formats | Format v2 |
| 2 | Original-envelope retention: refs+digest vs encrypted body? | Evidence | `envelope_digest` recompute |
| 3 | HA-safe consumption store (CAS KV, Postgres advisory locks, single-writer log)? | Gate/persistence | HA |
| 4 | Unit registry contents and governance? | Policy/types | Cross-harness packs |
| 5 | Lease granularity per-call vs per-session? | Broker | Roadmap step 3 |
| 6 | Production attestor default (SPIRE/mTLS/cloud)? | Platform | Any P6 production claim |
| 7 | Push vs pull status distribution per deployment? | Control-plane | Roadmap step 7 |
| 8 | Downstream-included allow-path latency budget? | Evidence-plane | Roadmap step 5 |
| 9 | Egress-control feasibility in target deployments? | Platform | G3 claims |
| 10 | Re-derivation input set for stateful predicates? | Evidence | P14 V3 claim |
| 11 | Which buyer opens the wallet first (security, platform, compliance)? | Founder/product | Next 10 conversations |
| 12 | Numeric autonomy-promotion bars? | Control-plane | Roadmap step 6 |
| 13 | External TSA selection and root distribution? | Evidence/ops | Real anchoring |
| 14 | Approval channel reference transport? | Approvals | Trusted-approver rollout |
| 15 | Semantic-overclaim testing beyond vocabulary? | Product/docs | P21 target completion |
| 16 | Multi-region evidence chains (D4 deferred)? | Architecture | Second region |

## S.5 Self-audit

- **Trade-offs (invariant family 1):** every core point states a rejected alternative in its scope or table rationale; conflicts C1-C5 and SC-1..SC-8 name both sides.
- **Quantified NFRs (3, 15):** only one measured latency travels (deny p95 8.4 ms, n=200, one laptop, 2026-12-12, method with the number in P18); all budgets not measured are labeled target or TBD-with-owner.
- **Failure rows consistent with durability (7, 30):** spool-full fails closed; `unknown` is never success; `pending_pq` is never plain valid; no error code maps to allow.
- **Measurement integrity (25, 39, 40):** numbers carry their method and denominator; private payloads are compared by digest, never content.
- **Reversibility labels on decisions (22):** SP-1..SP-8 each carry one.
- **ADR completeness (8):** each SP entry has alternatives, consequences, confidence, and a trigger.
- **Criteria, baselines, dates, owners (9):** open questions carry owners and "needed before" gates; no dates are invented; the only dated measurement is cited with its date.
- **Persona/scenario trace (62) and vision trace:** all 21 VISION points are specified; every requirement maps to an invariant and a DESIGN section; no vision element is omitted.
- **Present-tense re-verification:** no code was executed for this document. Today statements come from `docs/LIMITATIONS.md` as read on 2026-12-22; they are not independently re-tested here.
- **Gates run:** no repository gate was run for this spec (it is a docs-only artifact and no gate covers semantic spec correctness). `check-claims.sh` is a vocabulary gate, not honesty proof; its PASS would not prove this spec correct, and it was not re-run here.

