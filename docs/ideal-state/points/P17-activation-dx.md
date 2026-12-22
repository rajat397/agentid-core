<!-- Ideal-state point P17. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P17. Activation reaches a real denied receipt fast

**Impact:** supporting. **Invariants touched:** I7.

### 1. Context and root
A control that is hard to install is not in the path. The first value must be a **real denied receipt** in the developer's own workflow, without an account, card or server. Root: activation time is the product's adoption bottleneck; the metric must be time-to-first-denied-receipt, not signups.
Today [S]/[P]: `mint-dev`, `config check`, `doctor` (wiring report), `wrap`, `hook-serve`, TRY-IT levels, import matrix, signed template library with verified fetch all ship; the time-to-first-denied-receipt metric is not published.

### 2. Target behavior
- Install once per harness, gateway or workspace; one paste-in config.
- Accountless local activation; claim-later accounts only for team sync/control.
- `doctor` checks config, keys, delegation, tools, policy, downstream before enforcement.
- Shadow mode first (bounded per C1); a mandate-pack library; dry-run migration from existing hooks/proxies.
- The published metric is time to first denied receipt, measured in a fresh environment with machine, date and method.

### 3. Interfaces and data model
`agentid quickstart`, `mint-dev --out DIR`, `config check --file`, `doctor [--config|--import|--import-mcp|--import-matrix|--discover|--discover-live]`, `wrap --config -- CMD`, `template fetch --url --trusted-signer`, `pack fetch --control-plane`, `hook-serve`. First-run target: `agentid quickstart` → a denied over-cap call → an offline-verified bundle, all local.

### 4. Invariants
- **U1** No account, card, or hosted service is needed for the first denied receipt.
- **U2** Every step is doctor-verifiable; misspelled config keys are surfaced by the effective-policy report (accepted parser debt otherwise).
- **U3** Migration is dry-run first: import → draft → diff → apply.
- **U4** Enforce only after a shadow window or explicit operator choice; the mode is visible in the receipt.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Misspelled config key silently ignored | Accepted debt; `doctor` prints effective policy so it is visible |
| Network unavailable | Local path still works; template fetch degrades |
| Wrong harness descriptor | Import matrix reports mismatch, keeps drafts |
| Existing hooks conflict | Dry-run diff before replace; never auto-remove |
| No downstream credential | Doctor fails with the exact missing item |

### 6. Security and privacy
Threats: insecure defaults (production keys in dev), copied configs with secrets, migration replacing a working guard. Answers: dev keys labeled and rejected in production, secret scanning of imports, dry-run, no auto-enforce. Privacy: doctor reports credential environment variable *names*, never values.

### 7. Acceptance tests
Positive: in a fresh container, the documented sequence reaches a denied consequential call with a receipt and an offline verification; the elapsed time is published with method.
**Negative controls:** `doctor` must fail on a config with a bad key, no delegation, or no downstream credential, listing each; a migration must not modify the existing config before the diff is confirmed; production must refuse dev keys.

### 8. Rollout slices
S1: quickstart to denied receipt benchmark and publication. S2: one paste-in config per harness. S3: import matrix dry-run for all descriptors. S4: mandate-pack library v1. S5: claim-later accounts.

### 9. Today vs target
Today [S]/[P]: commands ship; the metric is not published; per-harness setup is still process-local (roadmap C6/C8).

### 10. Open questions
- What is the exact measured time-to-first-denied-receipt today, and on which machine? *Owner: product/devrel. Unmeasured so far.*
- Which pack is the first pack (coding agent with repo credentials? support refund?) - the founder Q&A locks the wedge to coding/ops agents with production credentials. *Owner: product.*
- Do we ship an npm launcher/Homebrew/container as the primary install? (Homebrew tap exists; npm unpublished; container exists.)

---
