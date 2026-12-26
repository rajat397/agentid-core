<!-- Normative spec P8. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P8. There is exactly one path

**Rev 2026-12-22:** normative G1-G4 grade table aligned with the coverage predicate; a missing hook binary now refuses/exits non-zero instead of proceeding; duplicate rules cross-reference their canonical IDs (adversarial review findings 3, 4, 12, 21).

**Rev 2026-12-22 (round 3):** NB-E004 now matches R04: a config-digest mismatch at startup refuses to start; detected at runtime it denies and stops serving (pass-3 P3-15).

**Rev 2026-12-25 (P8-A):** implemented the mechanical G1/G2 core: generated coverage report with per-path predicate evaluation and evidence-digest-bound grades (G3/G4 only with deployment evidence digests, never inferred), `doctor coverage` (exit 1 on any UNCOVERED consequential path), startup integrity refusals (NB-E003 group/world-writable config, NB-E004 config-digest pin mismatch stamped by compile, NB-E005 configured hook binary absent), receipts carry `policy_digest` = effective config digest, `wrap` child environment scrubbed of credential material, environment inspection by name only, and shadow bounds (no shadow execution for irreversible classes, unclassified effects, or failed config integrity; custody-less child-forward paths grade UNCOVERED but remain shadow-triable; shadow time-box via mandatory `shadow_expires_at` (required at construction since P8-B)).

**Impact:** core. **Invariants touched:** I1, I3.

## P8.1 Scope and conformance target

This point governs non-bypassability: the coverage predicate, the graded claim G1-G4, the coverage report, gate config integrity, environment scrub, and the bounds on shadow. It does not govern credential custody itself (P9) or harness discovery (P16).

Conformers: the **gate/broker**, the **harness adapter/wrapper**, the **deployment** (for G3/G4 evidence), and **`agentid doctor coverage`**.

## P8.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P8-R01 | MUST | Every effect path MUST be classified by the coverage predicate `Covered(p) := Custody(p) ∧ NoAlternateCredential(p) ∧ GateOnPath(p) ∧ ConfigIntegrity(p)`. | I1 | T-P8-R01 | §D P8 §2 |
| P8-R02 | MUST | Non-bypassability MUST be claimed only for paths where the coverage predicate holds, at the grade the deployment has demonstrated per the normative grade table (§P8.3). Custody alone (G1) MUST NOT be reported as non-bypassable. A grade MUST be printed by a generated coverage report and MUST NOT be inferred upward. | I1 | T-P8-R02 | §D P8 §2 |
| P8-R03 | MUST | The agent process MUST hold no downstream secret: an environment/file-descriptor inspection MUST find none of the configured secret material (canonical rule P9-R01). | I5 | T-P8-R03 | §D P8 §4 |
| P8-R04 | MUST | The gate MUST refuse to start when its config, binary or keys are writable by the agent's OS user, when the pinned config digest mismatches, when a configured credential name is present in the child environment, or when production uses a dev signer or dev attestor (canonical rule P6-R01). | I3 | T-P8-R04 | §D P8 §3 |
| P8-R05 | MUST | Every configured consequential tool MUST appear in the coverage report as covered (with grade) or `UNCOVERED` (with an owner). The report MUST be generated, never hand-written, and an unwired path is a defect, not a caveat. A configured consequential tool whose hook binary is missing MUST be refused by `doctor`/install, and the wrapper MUST exit non-zero at call time; it MUST NOT proceed under harness-default permissions. | I1 | T-P8-R05 | §D P8 §4 |
| P8-R06 | MUST | A shadow trial MUST NOT apply to an uncovered path and MUST NOT apply to an irreversible effect class (spend, delete, deploy, privilege, export). A shadow trial MUST be time-boxed with an expiry and reported as advisory, never as enforced. Execution under shadow is bounded by P11-R10 (enforce-mode contract) and C1. | I1 | T-P8-R06 | §D P8 §4, §A.5 C1 |
| P8-R07 | MUST | The gate's effective config digest MUST be recorded at startup and included as the policy digest in each receipt, so any config change is visible. | I3 | T-P8-R07 | §D P8 §4 |
| P8-R08 | MUST | Child processes on a covered path MUST receive a scrubbed environment, and reserved authority fields from agent input MUST be stripped (canonical reserved-key rule P10-R02; identity-specific rule P5-R02). | I3 | T-P8-R08 | §D P8 §2 |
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

Coverage grades (normative; each grade is the predicate of P8-R01 plus the listed evidence; this table is the single ladder for the point and for SC-6):

| Grade | Evidence satisfied | Permitted claim |
|---|---|---|
| G1 | `Custody(p)` only | "credential custody on p" - never non-bypassable, never I1 |
| G2 | `Custody ∧ NoAlternateCredential ∧ GateOnPath ∧ ConfigIntegrity` (the full predicate) | "non-bypassable on p within the inspected host boundary" - the minimal I1 claim |
| G3 | G2 plus an egress allowlist proving no route to the downstream except the broker | G2 claim plus "network-egress-bounded" |
| G4 | G3 plus OS-level confinement of the agent process | G3 claim plus "confined" |

The grade is printed per path by the generated report (P8-R05) and is never inferred upward (P8-R02). G3 and G4 are deployment evidence, not code claims.

## P8.4 State machines

Path: `unclassified → covered(grade) | uncovered(owner) | excluded(reason)`. A path never moves upward in grade without a new generated report and its evidence digest; it moves downward automatically when inspection fails.

Shadow trial: `proposed → active` (requires covered path, reversible classes only, expiry set) `→ expired → concluded` (report written). `active → aborted` on any discovered alternate credential. Any trial request on an irreversible class or uncovered path is refused.

## P8.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `NB-E001` | gate/broker down | agent loses access by construction on covered paths (G2+); at G1, stated |
| `NB-E002` | alternate credential detected | path grade-failed; no I1 claim |
| `NB-E003` | gate config/binary/keys agent-writable | refuse to start |
| `NB-E004` | config digest mismatch | at startup: refuse to start (R04); detected at runtime: deny consequential and stop serving |
| `NB-E005` | hook binary absent | refuse to enable the tool (`doctor`/install fail) and the wrapper exits non-zero; if the harness cannot be controlled at all, the path is `UNCOVERED` with an owner and an accepted-gap record - never a silent proceed under harness-default permissions |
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
| R05 | Report lists every configured consequential tool. | An unmapped consequential tool silently absent fails (NC4). | A tool added after the report generation appears as uncovered on the next run; a hook binary removed after install makes the wrapper exit non-zero, and a harness proceeding under its own permissions fails the test. |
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
| P8-R01 | `partial` | `GenerateCoverageReport` classifies every configured tool path by the four predicates (custody = gate-held resolvable credential or Connector execution, no-alternate-credential from inspection input, gate-on-path, config integrity). Configuration-shape classification: it cannot by itself prove host-level reachability, hence `partial`. |
| P8-R02 | `partial` | Grades are printed only by the generated report (per path + weakest-path overall) with an evidence digest; custody alone (missing predicates) is UNCOVERED, never G2; G3/G4 require well-formed evidence digests (`sha256:<64hex>`, format-verified and bound into the report evidence digest; artifact content verification is deployment evidence, D-15) and are never inferred upward (arbitrary strings and OS-only evidence stay G2). |
| P8-R03 | `partial` | `InspectEnvironmentForSecrets` (names only) plus `InspectCredentialChecklist` (credential-shaped env names excluding gate-configured names + known credential files, agent home resolved from `agent_uid` when set); `wrap` children run with a scrubbed environment. Fd-level inspection of arbitrary agent processes remains deployment evidence (G4), not a code claim. |
| P8-R04 | `partial` | Startup refuses: group/world-writable or unreadable config, agent-UID-owner-writable config or immediate parent directory, group/world-writable or agent-writable key files (loader-known trust-anchor files + `key_paths` operator list incl. hook binary), config-digest pin mismatch (NB-E004, compile-stamped), configured hook binary absent/not executable (NB-E005, also rechecked at call time), production dev signer/attestor and shadow mode (P6-R01, existing). Limits: an absent pin on a hand-written file config fails the integrity predicate but does not refuse startup; gate binary writability is startup-checked via `gateBinaryWritable` (world/agent-group/agent-owner with membership resolution; single-UID dev deployments refuse — documented). |
| P8-R05 | `shipped` | `agentid doctor coverage --config` generates the report (every consequential tool covered-with-grade or UNCOVERED with owner; read-only tools excluded with reason) and exits 1 on any UNCOVERED path. A configured-but-missing hook binary makes the path uncovered and startup refuse. |
| P8-R06 | `partial` | Shadow construction requires `shadow_expires_at` (NB-E006; malformed RFC3339 refused); execution is refused pre-Act for irreversible effect classes, unclassified effects, and failed config integrity; wrapper records shadow trials (active→expired evaluated on read; reload to enforce concludes them). Limits: custody-less child-forward paths grade UNCOVERED in the report but remain shadow-triable (wrap/proxy interception is the historical shadow use); trial reports auto-persist at serve startup (all serving entry points incl. claude-hook, whose errors block via exit 2), on reload-conclusion, and via `agentid shadow report` (D-16 narrowed to pure time-passage triggers). S2-01 consequential denials already never forward in shadow. |
| P8-R07 | `partial` | Effective config digest is computed at wrapper startup (tools, fleet, mode, chain IDs, profile digest + URI — compile stamps URI into profile.json since P8-B, P1-R05 golden regenerated, attestation age, unknown-effect rule content, recertify window, break-glass role, bundle TTL, auto-register, shadow expiry, hook binary, lifecycle dirs, attestation bindings, trusted-approver flag and trusted-key/role content digests), pinned in `mcp.json` by compile (`config_digest_pin`), recomputed on reload, and stamped as `policy_digest` into Act and denial receipts. Compile predicts loader key/role loading from `compile` flags (`--trusted-approver-keys`, `--trusted-approver-roles`, `--approver-registry-source`). Exclusions (hence `partial`): runtime PolicyProvider-supplied profiles; signer identity; break-glass dual/review-required content (startup-enforced constants); distinct undigestible in-memory profiles (one shared marker digest; JSON-loaded profiles are always canonicalizable). The pin is unsigned same-file tamper-evidence, not config authenticity (signed bundle is the authenticity root where present). |
| P8-R08 | `shipped` | `wrap` children receive `ScrubChildEnv` output (configured credential names + credential-shaped names removed); reserved authority fields are stripped per P5/P10 (existing). |
| P8-R09 | `shipped` | Static-key downstreams: the gate resolves the credential server-side (`resolveCredential`) and executes the downstream call itself; the agent/child never receives the key (also env-scrubbed in wrap mode). Richer broker-executor/lease machinery is P9. |
| P8-R10 | `partial` | Alternate-credential checklist findings (env shape, known credential files, configured-name absence) grade-fail paths to UNCOVERED via doctor inspection input (NC1 falsifier). Arbitrary host hunting (metadata endpoints, unknown sibling configs) remains deployment inspection evidence (DEFERRED.md). |
| P8-R11 | `partial` | G3/G4 grade only from evidence digests bound into the report (`EgressEvidenceDigest`/`OSConfEvidenceDigest` fields, part of the evidence digest); doctor takes real artifact files (`--egress-evidence-file`, `--os-evidence-file`), never plain strings. Artifact templates and semantic validators shipped (`docs/reference/coverage-evidence.md`); artifact *production* against a live deployment remains (D-15 narrowed). |

## P8.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | How far can egress enforcement go in typical deployments; is a forward proxy acceptable? | Platform | G3 pilot. |
| 2 | Can the harness host also host the broker in every target harness? | Architecture | Harness matrix review (D12 assumes yes). |
| 3 | What is the G3/G4 evidence format an auditor can re-run? | Security | Audit rehearsal. |
| 4 | On hosts without OS confinement, is G2 enough to claim I1? (This design: only where inspection shows no alternate credential, and say so.) | Security/architecture | Founder decision; recorded as A5. |

---
