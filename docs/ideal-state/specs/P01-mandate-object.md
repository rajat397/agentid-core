<!-- Normative spec P1. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P1. The mandate is one signed, readable object

**Rev 2026-12-22:** `allow` is an exact `(effect, action, system)` grant list, never combined pairwise; the mandate schema types are defined; the receipt-digest clause is delegated to P13-R03 (adversarial review findings 1, 10, 16).

**Rev 2026-12-22 (round 2):** the R03 catch-all exception now has a schema representation (`unknown_effect_rule`); `principal` uses the shared `PrincipalRef` owned by P5 §3 (re-review N2, N7).

**Rev 2026-12-22 (round 3):** R03 folds the unknown-effect catch-all into the routing clause and states that approval never substitutes for a grant; R01 lists `prev_version_hash` and `stage_ceiling`, the schema gains `stage_ceiling`, bundle member types are named, and the digest floor is defined as a version/digest pair (pass-3 P2-1, P2-2, P2-4, P3-9, P3-16, P3-18).

**Rev 2026-12-23:** trust is a separate axis from provenance (founder decision, slice P1-T). `provenance` describes only how the policy text was produced and stays truthful forever; `trust_source` (`authored`|`inherited`) says where the trust anchors came from. R01 trust fields are required again for every v1 mandate, and a non-authored mandate may carry them only as `inherited`, exactly matching the operator baseline.

**Rev 2026-12-23 (round 2):** policy validity and installability are separate states (founder decision, slice P1-U, ADR SP-9). The trust fields are requirements of an *installable* mandate, not of a policy-valid one, so a draft can be policy-complete, signable and never enforced. R01 and R10 are amended; no requirement ID or count changes.

**Impact:** core. **Invariants touched:** I2, I3, I7.

## P1.1 Scope and conformance target

This point governs the mandate object: its schema, signing, deterministic compilation into a bundle, version chaining, widening control, projection lineage, and the gate's consumption rules. It does not govern how the gate evaluates individual actions (P10/P11), how mandates are approved by humans (P7), or the storage of evidence (P15).

Conformers: the **mandate compiler** (`agentid mandate`/`compile` tooling), the **gate/broker** that loads and pins a bundle, and the **projection generator** (pack build). An implementation may conform to P1 without P14; it may not claim the overall authority-broker profile without P1.

## P1.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P1-R01 | MUST | A mandate MUST validate against the versioned schema `agentid-mandate/v1` and carry every required policy field: `schema_version`, `id`, `version`, `prev_version_hash`, `principal`, `agent_id`, `environment`, `purpose`, `allow`, `deny`, `require_approval`, `stage_ceiling`, `data_classes`, `session_scope`, `expires_at`, `recertify_every`, `evidence_retention`, `provenance`. A missing required field is a validation error, never a default. Completeness has two statements, policy validity and installability: the policy object is complete (the fields above), and an **installable** mandate also carries the trust - `approver_registry`, `principal.issuer` and `trust_source` - whatever the provenance, where `trust_source` says whether a human authored the anchors or they were inherited unchanged from the operator baseline. A draft can be policy-complete and not installable; a non-installable mandate is never enforced. | I7 | T-P1-R01 | §B P1 §3 |
| P1-R02 | MUST | A mandate without `expires_at` MUST be a compile error, never a warning and never an open-ended default. | I7 | T-P1-R02 | §B P1 §4 |
| P1-R03 | MUST | A request MUST be decided on one exact `(effect, action, system)` tuple matched against `allow.permissions`: the three fields match as one tuple, no entry ever combines its effect with another entry's action or system, and a non-match is a deny. An approval is an obligation on a granted request, never a substitute for a missing grant: `require_approval` MAY attach to a granted request but MUST NOT turn a missing grant into an allow, and an approved request is re-evaluated (P11). An effect class unknown to this schema version MUST be a compile error when a mandate names it, and a request naming one MUST be denied, unless the mandate carries `unknown_effect_rule`; that catch-all routes an unknown-class request to `approval_required` for human review instead of a silent deny, but it is not a grant, and an approved unknown-class request is still denied for execution until the effect is classified into a known class (P16) or a newer mandate schema grants it. No unstated default allow exists. | I7 | T-P1-R03 | §B P1 §4 |
| P1-R04 | MUST | Every enforced element of the compiled bundle MUST carry a provenance pointer into a mandate clause, and compilation MUST fail if any enforced field is orphaned (no pointer). | I2 | T-P1-R04 | §B P1 §4 |
| P1-R05 | MUST | Compilation MUST be deterministic: the same mandate plus the same registry version set produces the identical bundle digest, independent of map iteration order; a semantically different mandate produces a different digest. | I6 | T-P1-R05 | §B P1 §3 |
| P1-R06 | MUST | The gate MUST reject an unsigned bundle, a bundle whose signature does not verify against a trusted key, and a bundle below the configured floor (a `(version, digest)` pair per §3: digests are never ordered against each other). Bundle signatures and `issued_at` MUST be excluded from the bundle digest (it covers the canonical unsigned policy body only); the receipt body digest is a different object and includes receipt `issued_at` (P13-R03, conflict SC-2). | I3 | T-P1-R06 | §B P1 §3 |
| P1-R07 | MUST | A change that widens compiled authority MUST require two distinct signatures: the mandate owner and a security approver. Requester equal to approver MUST be a compile error, and a widening without both signatures MUST NOT install. | I2 | T-P1-R07 | §B P1 §4 |
| P1-R08 | MUST | Mandate versions MUST chain by `prev_version_hash`; a version that does not verify against its predecessor MUST be rejected. | I6 | T-P1-R08 | §B P1 §4 |
| P1-R09 | MUST | Every per-harness projection MUST be a subset of the mandate it was compiled from, MUST carry that mandate's digest and provenance index, and the gate MUST check the embedded mandate digest against its configured floor (a pinned digest: equality only, no hash ordering) before use. | I2 | T-P1-R09 | §B P1 §4, §A.5 C4 |
| P1-R10 | MUST | A generated (non-authored) draft MUST NOT propose approver identities, credentials, downstream endpoints, or new trust: it MAY carry `approver_registry`/`principal.issuer` only with `trust_source: inherited`, exactly matching the operator-supplied trust baseline, and MUST NOT set `trust_source: authored`; compilation MUST reject a draft that does (MD-E011). The `provenance` label (`authored`/`generated`/`imported`/`incident-derived`) describes only how the policy text was produced and MUST survive into the signed version; a human adopting a draft does not relabel it. A draft may also propose no trust at all: it is then policy-valid but not installable, remains signable, and is never enforced (P1-R01). | I3 | T-P1-R10 | §B P1 §6 |
| P1-R11 | MUST | The approver registry reference MUST be pinned by digest in the signed bundle; a registry change without a corresponding mandate change MUST be rejected. | I3 | T-P1-R11 | §B P1 §6 |
| P1-R12 | MUST | The gate MUST fail closed (deny consequential; the receipt is subject to P13-R01(a) when the signer is down) when the bundle is unavailable, when the pinned digest mismatches, or when the bundle is stale beyond its declared TTL. Within TTL it MAY decide on the last-good signed bundle and MUST expose a staleness metric. | I7 | T-P1-R12 | §B P1 §5 |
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
  principal           PrincipalRef REQUIRED  (P5 §3) - OIDC-verifiable reference; never a raw email
  agent_id            string   REQUIRED  attested agent identity reference (P6)
  environment         string   REQUIRED  "production" | "staging" | ... ; "production" is exact-match
  purpose             string   REQUIRED  human-readable, non-empty
  allow               AllowBlock REQUIRED
    permissions       []Grant    REQUIRED  exact {effect, action, system}; one entry grants exactly one triple
    caps              []Cap      OPTIONAL  {key, amount, unit}
    windows           []Window   OPTIONAL  {from, until, tz: UTC only}
  deny                []Clause   REQUIRED (may be empty)  explicit prohibitions, deny-overrides
  require_approval    []ApprovalRule REQUIRED (may be empty)  {effect|amount_above|system -> approver_role, dual}
  unknown_effect_rule UnknownEffectRule OPTIONAL  explicit catch-all: routes effect classes unknown to this schema version to approval; absent ⇒ an unknown effect class is a compile error
  data_classes        []string   REQUIRED  may be empty; values from the deployment's class registry
  session_scope       string     REQUIRED  one of per_call|session|task, with a max lifetime
  stage_ceiling       StageCeiling REQUIRED  the maximum stage a request may reach (P11-R05)
  break_glass         BreakGlassRule OPTIONAL  {role, dual, review_required: true}
  approver_registry   RegistryRef REQUIRED to install {id, version, digest}
  expires_at          time       REQUIRED  RFC3339 UTC
  recertify_every     duration   REQUIRED  > 0
  evidence_retention  duration   REQUIRED  >= 0
  provenance          enum       REQUIRED  authored|generated|imported|incident-derived (how the policy text was produced)
  trust_source        enum       REQUIRED to install  authored|inherited (a human chose the anchors, or they came unchanged from the operator baseline)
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

Schema types used above (a field is non-empty unless marked otherwise):

```text
Grant            {effect: enum read|write|spend|deploy|delete|export|privilege, action: string, system: string}
Cap              {key: string (budget key, P2/P12), amount: integer minor units, unit: string}
Window           {from: time, until: time, tz: "UTC" only; from < until}
Clause           {effect?: enum, action?: string, system?: string, predicate?: TypedPredicate}
                 at least one selector REQUIRED; every present selector must match; deny-overrides
ApprovalRule     {effect?: enum | amount_above?: {amount, unit} | system?: string,
                  approver_role: string, dual: bool}
                 at least one selector REQUIRED
UnknownEffectRule {approver_role: string, dual: bool}
                 catch-all only for effect classes unknown to this schema version; it never matches a known class
RegistryRef      {id: string, version: uint, digest: digest}
StageCeiling     enum read | plan | side_effect, ordered read < plan < side_effect
```

The grant tuple is named `Grant`, not `Permission`, because P2 defines `Permission` as the exact `(action, system)` pair. `Signature` is the shared signed-artifact type defined in SPEC-00-CONVENTIONS §0.7. `TypedPredicate` is defined in P3.

Bundle member types are compiled artifacts, not wire types: their internal encoding is implementation-defined, strict decoding rejects unknown fields, and every enforced element carries a provenance pointer (R04).

```text
DelegationRoot      a depth-0 Delegation (P2 §3)
ValidationProfile   deployment validation inputs consumed by P2 (depth cap) and P16 (classification floors)
ToolClassification  the classification fields of ToolRegistration (P16 §3)
LeasePolicy         compiled lease bounds consumed by P9 §3
ApprovalRoute       compiled require_approval rules consumed by P7
LifecycleRule       compiled expiry/recertification/break-glass rules consumed by P4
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
| `approved` | install | gate floor check (at or above the floor version/digest pair, §3 note); previous bundle retained | `active` |
| `active` | supersede | new version approved and installed | `superseded` |
| `active` | revoke | signed revocation or kill switch (P4) | `revoked` (terminal for that version) |
| `active` | expire | now > `expires_at` | `expired` (terminal for that version) |
| `active` | recertification due | now > last_recertified + `recertify_every` | `active` but `recert_due=true`; consequential calls require re-approval per policy |

`revoked`/`expired` mandate versions never return to `active`; reinstatement is a new version with a higher `version` and a valid chain.

**Floor.** A configured floor is a `(version, digest)` pair, never a bare hash. A bundle is at or above the floor when its `version` is greater than the floor version, or its `version` equals the floor version and its digest equals the floor digest. Digests are never ordered against each other: a different digest at the same version is below the floor, and no lexicographic hash comparison is ever meant.

## P1.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `MD-E001` | unparseable or schema-invalid mandate | compile error; terminal for this version |
| `MD-E002` | missing `expires_at` | compile error; terminal |
| `MD-E003` | unknown effect class not routed to approval | compile error; terminal |
| `MD-E004` | untrusted or missing bundle signature | gate denies consequential, receipted; no retry |
| `MD-E005` | bundle below configured floor (lower version, or a different digest at the floor version) | gate denies; receipt names floor version, floor digest and presented digest |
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
| R03 | An allowed exact tuple `(read, get, prod-db)` evaluates to allow; an unknown effect class with `unknown_effect_rule` set compiles and evaluates to `approval_required`. | A request `(write, get, prod-db)` whose effect and system each appear in `allow` but whose action is listed only with another effect is denied; a per-dimension matcher that allows it fails. An approval rule matching a request with no grant does not produce an allow after approval. | `(read, get, prod-db)` + `(delete, drop, staging)` never yields `(delete, drop, prod-db)`; a typo'd effect class (`spedn`) with no `unknown_effect_rule` is a compile error, not a silent deny-by-default that pretends the rule exists; an approved unknown-class request without a matching grant is still denied for execution. |
| R04 | Provenance index covers 100% of enforced fields. | A bundle field with no pointer fails compile. | A pointer to a non-existent mandate clause fails compile. |
| R05 | Two compiles with shuffled maps are byte-identical after canonicalization. | A compiler that iterates maps unsorted produces different digests and fails. | A one-character semantic change produces a different digest. |
| R06 | Signed bundle with trusted key loads. | Unsigned bundle, wrong-key signature, and a bundle below the floor (lower version, or a different digest at the floor version) each are rejected. | Reordering `signatures` does not change the bundle digest; changing `issued_at` does not change it. (The receipt-side direction is P13-R03's vector.) |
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

> **Superseded (2026-12-26):** this table is the 2026-12-22 design-time
> assessment. Implementation status is canonical in
> `docs/ideal-state/IMPLEMENTATION.md` (tracker + slice logs); rows below
> are retained as the historical baseline.

| Requirement | Today | Source / gap |
|---|---|---|
| P1-R01 | `partial` | v1 required fields, strict decoding, version chain, the policy/installability split and the typed duration/data-class checks are enforced at compile (P1-A..P1-W: `compile --draft` emits a marked non-installable preview and the gate refuses it; LIMITATIONS P1-U/P1-W); the full v1 field set is not yet consumed end to end (opaque tool schemas, authored mandate lists). |
| P1-R02 | `target` | Missing expiry as a compile error is not recorded as shipped. |
| P1-R03 | `partial` | Deny-listed/out-of-scope tools compile with warnings and deny at runtime (LIMITATIONS "Mandate compiler MVP"); unknown-class-as-compile-error is target. |
| P1-R04 | `partial` | The compiler emits a provenance index (artifact pointer -> mandate pointer) for mandate-derived enforced elements plus a signed `provenance_exemptions` ledger for enforced elements that are not mandate-derived (the canned profile, the tools registry), and an element with neither fails compile (P1-O/P1-W; LIMITATIONS P1-O/P1-W). No gate independently re-derives provenance, and lease/lifecycle members are not emitted yet. |
| P1-R05 | `partial` | A deterministic bundle digest is golden-pinned (map key order, tools registry order, `allowed_args`; LIMITATIONS "Mandate compiler MVP", P1-R/P1-R2/P1-R3). Authored mandate lists are signed content: reordering is a different mandate and a different digest by ruling (P1-W, pinned by tests). The residual is the array inside an opaque `tool_schema`, committed verbatim because JSON Schema array order can be semantic. |
| P1-R06 | `partial` | `compile --require-signed --trusted-signer` verifies kid+signature (LIMITATIONS "Mandate signing"); a configured floor at the gate is target. KMS-backed signing is target. |
| P1-R07 | `partial` | Compile requires two distinct mandate signatures for a widening (`--predecessor`) and the gate re-checks the signed verdict against two distinct bundle signatures (MD-E006/MD-E007); the bundle signers are dev-file keys not bound to the owner/approver roles, which stay positional (LIMITATIONS P1-N/P1-Y). |
| P1-R08 | `target` | Version chaining `prev_version_hash` is not recorded as shipped. |
| P1-R09 | `partial` | `pack build|verify|apply` checks projections narrow and carry the mandate digest + provenance index at build time, and the gate requires the deployed lineage in `mcp.json`, compares it with the signed bundle and applies the floor to the signed mandate (LIMITATIONS P1-O/P1-Y); the profile stage allowlist is not projected and pack's `harness.json` lineage is not read by the gate. |
| P1-R10 | `partial` | The draft rule refuses concrete approvers, credentials, endpoints and un-inherited trust anchors (MD-E011), a trust-free draft is a marked non-installable preview, and the label is bound by the signature (LIMITATIONS P1-S/P1-T/P1-U); the gate does not surface the label. |
| P1-R11 | `target` | Registry pinning is not recorded as shipped. |
| P1-R12 | `partial` | Policy-unavailable fail-closed is shipped (LIMITATIONS F1/D2 framing; control-plane client: past MaxAge a fetch failure is policy-unavailable and the gate must deny). Bundle TTL at the gate is not shipped ("no 15m bundle TTL" correction, LIMITATIONS 2026-12-12 design-agent pass). |
| P1-R13 | `partial` | `receipts simulate` replays a receipt sink against a draft mandate (LIMITATIONS "Mandate simulation"); shadow per-surface and promotion gating remain target/operator-side. |
| P1-R14 | `partial` | `agentid mandate import` converts the legacy three-artifact deployment into a v1 mandate (`provenance: imported`) plus tools.json, refusing unexpressible authority and reporting unmappable fields (LIMITATIONS P1-V). Tool mappings are still a direct compile input and mcp.json remains editable as a source, so import-only is not enforced until P16 discovery. |

Nothing above is `shipped` in full. The strongest today claims are the compiler, signing with dev-file keys, and pack build/verify/apply, all `partial` against these requirements.

## P1.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | One mandate file per agent, or a repo with includes? | Mandate/compiler | First fleet with more than 10 agents. |
| 2 | Is natural-language → draft generation part of the deterministic core or an operator tool? | Product | Decision needed before any draft generator ships; the core must stay deterministic either way. |
| 3 | First-class fleet root mandate, or per-agent mandates plus root budget keys? | Architecture | Budget-key design in P2/P12 (fleet predicates). |
| 4 | How is the approver registry governed and rotated? | Control-plane | Registry rotation ceremony design (roadmap C4). |

---
