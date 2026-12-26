<!-- Normative spec P11. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P11. Decision semantics are explicit and explainable

**Rev 2026-12-22:** R09 cites the single receipt-exception list; R10 is scoped to enforce mode with shadow receipts; stage and effect class are separated; the reason-code catalog is normative-minimum and `indeterminate` is never persisted (adversarial review findings 2, 4, 11, 17, 18).

**Rev 2026-12-22 (round 2):** R09 points at P13-R01(b), the single statement of the read-without-receipt exception (re-review N6).

**Rev 2026-12-22 (round 3):** R05 names the mandate's `stage_ceiling` field (P1 §3); §3 defines `Obligation` and `EvidenceRef` (pass-3 P2-2, P3-16).

**Rev 2026-12-26 (P11-A slice 1):** injected decision clock (`MCPWrapperConfig.Now` -> Act `At` -> receipt `issued_at`), versioned reason-code catalog derived at the Validate chokepoint and stamped into every receipt decision (`reason_code` + generated `explanation`), coarse agent-facing denial reasons (code only, full facts in receipt), `agentid explain` (coarse/full views), mandate stage-ceiling projection into delegation constraints, and unknown-obligation-kind denial (indeterminate). Remaining: verdict golden suite (R08), entrypoint matrix (R10), receipt gaps on hook/proxy paths (R09).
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
| P11-R05 | MUST | The requested stage MUST be ≤ the mandate's `stage_ceiling` field (P1 §3), ordered read < plan < side_effect. | I2 | T-P11-R05 | §D P11 §4 |
| P11-R06 | MUST | An unknown consequential capability MUST resolve to approval-required or denial, never allow. | I7 | T-P11-R06 | §D P11 §2 |
| P11-R07 | MUST | Every verdict MUST carry a stable machine reason code from a versioned catalog and a human-readable explanation generated from evaluated facts; every reason code MUST have a test. | I6 | T-P11-R07 | §D P11 §3 |
| P11-R08 | MUST | The same inputs MUST produce the same verdict (golden tests with `now` fixed). | I6 | T-P11-R08 | §D P11 §4 |
| P11-R09 | MUST | Every consequential verdict, allow or deny, MUST be receipted with its reason. The bounded exceptions are the single list in P13-R01 (signer-down denies the action; bounded reads under an explicit read policy may proceed without a receipt, P13-R01(b)), and each MUST be surfaced, never silent. | I6 | T-P11-R09 | §D P11 §4 |
| P11-R10 | MUST | The client contract MUST be that, in enforce mode, only `allow` permits execution: `approval_required` MUST NOT execute, at every entrypoint. In shadow mode a would-deny action MAY be forwarded only under P8-R06's bounds (covered path, reversible effect class, time-boxed), and the shadow receipt MUST record the advisory verdict and the trial authority that permitted the forward. | I7 | T-P11-R10 | §D P11 §6 |
| P11-R11 | MUST | The explanation MUST be derived from the evaluated facts; the full explanation is stored for humans in the receipt, and the agent receives at most a coarse reason. | I7 | T-P11-R11 | §D P11 §6 |

## P11.3 Data model

```text
Verdict
  decision enum REQUIRED  allow | deny | approval_required
                          // indeterminate is an evaluation result rendered as deny (R04), never persisted
  reason ReasonCode REQUIRED  from the versioned catalog
  obligations []Obligation REQUIRED (may be empty)
  evidence EvidenceRef REQUIRED
  explanation string REQUIRED  generated from evaluated facts

Obligation   {kind: string, approver_role?: string, dual?: bool, before_effect: bool, reason: string}
             // a duty attached to the verdict; the approval form is ApprovalObligation (P2 §3).
             // kind must be a registered obligation kind; an unknown kind is Indeterminate ⇒ deny.
EvidenceRef  {policy_digest: digest, chain_head: digest, predicate_results_digest: digest}

ReasonCode catalog (versioned enum; normative minimum set - an implementation MAY add
codes only through its published catalog, and every code needs a test):
  allowed, denied_explicit, denied_no_matching_permission, denied_stage_ceiling,
  denied_provenance, denied_expired, denied_revoked, denied_unknown_tool,
  denied_policy_unavailable, denied_indeterminate, approval_required,
  approval_expired, approval_mismatch, replay_rejected, budget_exceeded, drift_blocked
```

Stage (`read | plan | side_effect`, R05) and effect class (`read | write | spend | deploy | delete | export | privilege`, P1/P16) are distinct vocabularies: `side_effect` is a stage, never an effect class.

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
| R09 | Allow and deny both mint receipts. | A deny path without receipt fails. | `approval_required` also receipts its state; signer down denies a consequential action rather than allowing it loudly; a bounded read without a receipt is allowed only under an explicit read policy. |
| R10 | `allow` executes. | `approval_required` executes in a wrong client; caught at each entrypoint. | Shadow verdict never executes as allow in enforce mode; in shadow a forwarded would-deny action carries a shadow receipt naming the advisory verdict and trial authority, and without it the forward is refused. |
| R11 | Explanation lists evaluated predicates. | Storing agent prose as the explanation fails. | Agent receives coarse reason only; a test asserts the full explanation is not returned to the agent. |

## P11.9 Conformance profile

`agentid-conformance/P11/v1-core`: P11-R01..R11 (all MUST). No `full` tier. A deployment may claim "deny by default on routed paths" without P11; "one decision function" requires R01/R02/R03/R10.

## P11.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P11-R01 | `shipped` | Injected decision clock threads gate, bundle TTL, recertification, attestation eviction, approval workflow, status skew, budget store, and lifecycle stores (P11-A slice 1 + round 5); direct `Act` callers without `At` remain wall-clock by design. |
| P11-R02 | `shipped` | Default deny on routed paths: MCP unknown-tool rejection, hook mapped-or-deny by default (LIMITATIONS 2026-12-12 hook bullet). |
| P11-R03 | `partial` | Deny-overrides is the fail-closed combining on routed MCP paths (HLD §9: routed MCP paths fail closed); an explicit deny+allow truth-table test is not recorded. |
| P11-R04 | `partial` | Invalid-arguments denial ships on MCP; the full indeterminate-renders-deny contract across all branches is not evidenced. |
| P11-R05 | `shipped` | Mandate `stage_ceiling` projects into delegation constraints at compile (provenance-indexed `/stage_ceiling`) and the validator denies above-ceiling stages (`denied_stage_ceiling`); compiled grants also narrow by ceiling. |
| P11-R06 | `partial` | Unknown tools deny on MCP and unannotated tools classify side_effect (fail-closed); the approval-or-denial routing for all unknown classes is not complete. |
| P11-R07 | `shipped` | Versioned 16-code catalog derived at the Validate chokepoint, stamped into every receipt (incl. denial/policy-set/bind-failure paths), completeness-falsified; generated explanations never falsely claim all-satisfied on denials. |
| P11-R08 | `shipped` | Golden verdict suite (`testdata/p11/verdicts.json`, UPDATE_GOLDEN regen) with fixed clock + restart-determinism falsifier; proxy pending eviction uses the wrapper clock. |
| P11-R09 | `partial` | Receipted denials now include hook strict-unmapped/missing-name, proxy list-changed and wire-drift, signer-absent (unsigned, `signer_unavailable` surfaced), and the nil-receipt Act path. Remaining: bounded-read exceptions live in P13-R01 (surfaced there). |
| P11-R10 | `partial` | Cross-entrypoint matrix falsified (MCP/hook/proxy/HTTP: only allow executes). Remaining: shadow receipts must record `mode: shadow` + advisory verdict + trial authority inside the signed receipt (P8-B trial reports carry authority externally). |
| P11-R11 | `shipped` | `agentid explain` coarse/full views; gate denials coarse everywhere (code only), full evaluated facts receipt-side; explanations derived from evaluated facts. |

## P11.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Is the reason code part of the signed receipt contract (versioned enum) or free text? (Design answer: versioned enum.) | Evidence/formats | Receipt schema v2. |
| 2 | How much explanation is stored vs recomputed from the bundle? | Evidence | Bundle availability analysis. |
| 3 | Does the agent see the reason code at all, or only a coarse deny? | Product/security | Leakage review. |

---
