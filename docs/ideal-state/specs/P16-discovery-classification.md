<!-- Normative spec P16. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P16. Tools are discovered and classified, not hand-mapped

**Rev 2026-12-26 (P16-A):** shipped: registration-time classification (closed effect set, fail-closed write default, TL-E001/TL-E002 validation at discovery/construction/compile/config-check); schema digests recorded on discovered/auto tools; signed RegistrationStore with drifted/tombstoned states wired into proxy auto-registration (drift blocks TL-E003 until stable re-registration; removal tombstones retained in inventory; signed records verified TL-E004 before apply; optional registrations.json persistence via RegistrationDir). Remaining: per-server explicit mappings in multi-server gateways, behavior-tier effect proposals (stage-only today), registration store in doctor drafts.

**Rev 2026-12-22:** stage and effect class are separated explicitly (`side_effect` is a stage, never an effect class); `Signature` is defined in SPEC-00-CONVENTIONS §0.7 (adversarial review findings 10, 11).

**Rev 2026-12-22 (round 3):** §3 names the mandate's `stage_ceiling` field as the stage bound (P1 §3, P11-R05) (pass-3 P2-2).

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
| P16-R04 | MUST | Server-declared annotations MUST be treated as untrusted hints: they alone MUST NOT produce a `read` floor, and contradictory or malformed annotations MUST yield the fail-closed stage `side_effect` and MUST NOT be classified `read`. `side_effect` is a stage, never an effect class (see §P16.3 and P11-R05). | I7 | T-P16-R04 | §F P16 §4 |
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
  stage enum read|plan|side_effect
  source enum auto|annotation|operator|behavior
  provenance enum untrusted(server-declared)|operator-signed
  api_scopes []
  discovered_at | tombstoned_at?
  signature? Signature
```

Two distinct vocabularies, never substituted for each other:
- **Stage** (`read | plan | side_effect`) is the dispatch ceiling checked against the mandate's `stage_ceiling` field (P11-R05, P1 §3). `side_effect` is a stage only.
- **Effect class** (`read | write | spend | deploy | delete | export | privilege`) is the closed taxonomy of P16-R02 that the mandate's allow tuple (P1) names.

Classification input priority: explicit operator mapping > signed registration > behavior-derived proposal > server annotation (untrusted) > fail-closed default: stage `side_effect`, effect class `write` (never `read`).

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
| R04 | `readOnlyHint` alone yields `read` only after the behavior floor. | A server declaring `readOnly` while receipts show a mutating method must be proposed raised; a test asserting it stays `read` must fail. | Contradictory hints (`destructiveHint` + `readOnlyHint`) ⇒ stage `side_effect` and effect class never `read`. |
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
| P16-R01 | `partial` | Discovery + wrap auto-registration record schema digests on every registration (absent schema pins canonical-null digest; malformed schema refused TL-E001). Remaining: persistent RegistrationStore is proxy-scoped (doctor drafts do not persist registrations); gateway tools/list does not auto-register. | 
| P16-R02 | `shipped` | Closed effect set enforced at registration derivation (discovery/proxy), construction, compile, and config-check (TL-E002); destructive->delete, default write. |
| P16-R03 | `shipped` | Unannotated/contradictory/malformed tools classify `side_effect`; unknown tools deny on MCP (LIMITATIONS "Discovery"; hook mapped-or-deny). |
| P16-R04 | `shipped` | Annotations are declarations, not proof; annotation-derived stages are opt-in (`auto_register_trust_annotations`) because annotations are server-declared; default `side_effect`; `idempotentHint` never lowers (LIMITATIONS "Startup auto-registration", "Discovery"). |
| P16-R05 | `shipped` | `classify propose|sign|apply` is raise-only; lowering refused without `--confirm-lower`; signed report verified against an explicitly trusted key (LIMITATIONS "Behavior classification"). |
| P16-R06 | `partial` | Schema-digest change in proxy auto-registration marks the tool drifted (blocked TL-E003 with receipt) until stable re-registration reclassifies it; compiled-pin drift still denies (EN-E003). Remaining: drifted explicit (non-auto) mappings have no reclassification workflow. |
| P16-R07 | `shipped` | Explicit config mappings always win; auto entries no longer duplicate; auto cannot collide with explicit action (LIMITATIONS adversarial-review fix on wrap/registration). |
| P16-R08 | `partial` | RegistrationStore.Apply verifies record signatures against trusted keys before apply (TL-E004; falsified tampered/untrusted). Remaining: operator-signed registration files from doctor/compile flows are not yet emitted; auto records are unsigned-untrusted by design. |
| P16-R09 | `partial` | Proxy removal tombstones registrations (inventory retained, reappearance registers anew; falsified). Remaining: persistence across gateway restarts without RegistrationDir is in-memory only. |

## P16.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | What evidence raises a `read` floor (shipped: ≥20 clean calls), and should the number be configurable? | Policy/classify | Calibration from pilot receipts. |
| 2 | How is the effect taxonomy kept stable across harnesses (a tool's effect may differ by deployment)? | Policy | Cross-harness pack data. |
| 3 | Who signs operator overrides - mandate owner or security approver (HLD floor: dual control for downgrades)? | Mandate/security | Downgrade policy review. |

---
