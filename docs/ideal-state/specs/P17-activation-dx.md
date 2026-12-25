<!-- Normative spec P17. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P17. Activation reaches a real denied receipt fast

**Rev 2026-12-22:** R06 cross-references the canonical P6-R01 rule and is labeled `partial`; R07 is `partial` (doctor reports and warns, no recorded non-zero exit) (adversarial review findings 7, 14, 21).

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
| P17-R06 | MUST | Production MUST refuse dev keys and dev attestors; the canonical rule is P6-R01 (also P8-R04, P19-R01). | I3 | T-P17-R06 | §F P17 §6 |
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
| P17-R06 | `shipped` | Production rejects `*DevSigner` (LIMITATIONS F1) and dev attestors at startup (`WA-E005`, canonical P6-R01 implemented in P6-A); production also requires an allowlisted production attestation method. |
| P17-R07 | `partial` | `doctor` validates config and reports credential-env presence by name only, with warnings (LIMITATIONS "Doctor MVP"); a recorded non-zero exit on each of the three failures is target. |
| P17-R08 | `partial` | Per-harness setup is process-local (roadmap C6/C8) (point file §9). |

## P17.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | What is the exact measured time-to-first-denied-receipt today, and on which machine? | Product/devrel | A fresh-environment run with the published method. |
| 2 | Which pack is the first pack (coding agent with repo credentials? support refund?)? The founder Q&A locks the wedge to coding/ops agents with production credentials. | Product | Wedge decision. |
| 3 | Is npm launcher/Homebrew/container the primary install? (Homebrew tap exists; npm unpublished; container exists.) | Distribution | Release-channel decision. |

---
