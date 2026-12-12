# Agentid adoption plan — build incrementally, prove each step

**Status:** active plan; positioning v2 is locked for founder approval. Not a claim of customers, revenue, certification, production readiness, or market size.

## 0. Locked core

**Problem:** agents inherit broad standing credentials, so possessing a token becomes permission to act. Human intent remains in prompts and chat while irreversible actions can execute outside the intended mandate, with no independent proof afterward.

**Core:** Agentid is the authority broker for AI agents. It replaces standing, broad credentials with scoped, expiring delegated capabilities (status-list revocation partial) and proves every consequential use.

**Primary line:**

> **Give agents scoped authority, not your credentials. Deny what exceeds it; prove the rest.**

**Supporting line:**

> Stop the agent action you never approved. Prove everything you did.

**Category boundary:** deterministic authorization for consequential agent actions. Not a general identity provider, not prompt-injection prevention, not model-output certification, and not protection for paths that bypass the gate.

## 1. How this plan is built

This plan is deliberately incremental. Each step must pass three gates before the next step expands scope:

1. **Correctness gate — is it true?**
   - Every public claim maps to code, a reproduced command/output, or a named primary source.
   - Current capability is separated from target capability.
   - No invented customers, metrics, certifications, or compliance outcomes.

2. **Completeness gate — is anything material missing?**
   - First-screen story, activation path, honest limits, security model, evidence path and support path are all present.
   - A reader can answer: what, who, how, what-is-the-catch, try-it, verify-it.

3. **Usefulness gate — does it reduce friction in a real workflow?**
   - Fresh-environment quickstart works first try.
   - Time-to-first-denied-receipt is measured.
   - False positives, latency and setup failures are recorded.

No step is declared done from prose alone. Each step ends with commands run, outputs captured, and residuals listed.

## 2. Deep-dive inputs already synthesized

### NanoClaw page/product invariants

NanoClaw’s public page follows a compact persuasion order:

1. Name and one-line value proposition.
2. Primary CTA plus community/GitHub proof immediately visible.
3. Quantified “why” comparison: codebase size, dependencies, configuration files, time-to-understand, security model and architecture.
4. Capability grid.
5. Simple architecture diagram.
6. Philosophy principles.
7. Three-line get-started path.
8. FAQ for setup, security, cost, platforms and customization.

Its product invariants that transfer:

- make the codebase and trust model understandable;
- isolate each session/agent behind explicit mounts and credentials;
- script the happy path, let a coding agent handle judgment calls;
- extend by skills/options instead of bloating the core;
- support multiple providers/channels without forcing one stack;
- keep credentials out of the agent process by default;
- let users fork and shape the system;
- answer security and setup objections directly in FAQ form.

What does not transfer: personal-assistant UX, messaging-channel sprawl, container-per-chat-session as the primary boundary, and consumer-scale virality assumptions.

### Cross-company invariants

- **Auth0:** developer-first simplification, exceptional quickstarts/docs, free activation before enterprise procurement.
- **Clerk:** framework-native components, accountless activation, claim-later identity, doctor verification, visible first success in the existing app.
- **Better Auth:** ownership inside the customer’s codebase/database, plugins, open governance and portable data.
- **Continue:** composable configuration blocks, standard packaging, workspace profiles and community-sharing mechanics.
- **Aider:** visible diffs, Git reversibility where applicable, lint/test feedback and reproducible benchmarks.
- **Ollama:** one-command local install, discoverable runnable artifacts, local-first defaults.
- **Cursor:** power-user workflow depth, shareable magic moments, habit formation before enterprise formalization.
- **Lovable/Bolt/v0:** zero-setup first run, previewable artifact, publish/remix loop.
- **LiteLLM:** drop-in gateway compatibility, virtual scoped keys, budgets/rate limits, credential centralization and existing-log export.
- **PostHog/Supabase:** genuinely useful free/local core; charge later for scale, retention, organizational controls and support.

## 3. Target first screen (repo and page)

The first screen must answer, in order:

1. **What painful thing happens?** An agent with broad credentials takes an irreversible action nobody approved.
2. **What changes?** Agentid brokers scoped authority outside the agent.
3. **Show me.** A terminal denial: dangerous call → denied → signed receipt → offline verification.
4. **Run it now.** One command from a fresh checkout.
5. **What is the catch?** Only routed paths are covered; unwrapped paths are out of scope.
6. **Why not hooks alone?** Hooks can block locally; Agentid adds independent credential brokering, cross-harness policy and portable evidence. Where managed hooks plus PR review plus SIEM are already sufficient, say so.

Standards and audit detail belong below activation proof.

## 4. Incremental build sequence

### Step 0 — Baseline and positive control

Deliverables:

- inventory current README/page claims against code and tests;
- run repository gates and record exact outputs;
- run the quickstart in a fresh directory;
- record setup failures rather than smoothing them over.

Exit gate:

- positive control reproduces allowed, denied and offline-verified outcomes;
- every public claim is either code-backed or explicitly labeled target/unverified.

### Step 1 — Surfaces: make the core legible

Deliverables:

- README and page hero use the v2 scoped-authority core;
- one visible denial demo above the fold;
- one-command activation path;
- permanence strip: Apache-2.0 core, no vendor call, customer-held evidence;
- honest-limits box directly under the value proposition;
- standards/audit material demoted below developer activation.

Exit gate:

- a cold developer can restate what, who, how, catch and first action;
- claims gates pass;
- playground tests pin the new copy.

### Step 2 — Mandate pack prototype

Deliverables:

- one human-readable signed mandate schema;
- compiler target map to current delegation, profile and tool classifications;
- strict validation: required fields, unknown consequential effects default to approval/denial;
- at least one coding/ops production-destruction pack with fixtures and expected reasons;
- dry-run output showing generated artifacts before enforcement.

Exit gate:

- pack compiles to current artifacts without hand-editing generated files;
- invalid packs fail closed with actionable errors;
- generated policy is reproducible from Git.

### Step 3 — Doctor and import

Deliverables:

- preflight checks for keys, delegation expiry, profile, tools, downstream connectivity, credential references and approval routing;
- import existing MCP/tool configurations into a shadow-mode draft;
- explicit approval before replacing hooks/proxies;
- rollback instructions for the previous configuration.

Exit gate:

- a user can go from existing config to shadow verdicts without reading internal schemas;
- every broken prerequisite produces a named fix.

### Step 4 — Harness-native packs and demos

Deliverables, only where verified:

- Claude Code coding-agent guard pack;
- MCP gateway guard pack;
- offline receipt verification demo;
- three short terminal recordings: freeze violation, over-cap payment/refund, schema drift after approval.

Each pack includes:

- synthetic target;
- dangerous call;
- expected denial reason;
- signed receipt;
- verification transcript;
- remix instructions.

Exit gate:

- each demo runs from a fresh directory;
- no demo implies production enforcement;
- no secrets or private payloads are embedded.

### Step 5 — Community distribution

Deliverables:

- legitimate launch sequence with disclosed authorship;
- community template/pack contribution guide with provenance and tests;
- integration directory entries only where the integration is real;
- public benchmark for activation time, latency, denial correctness and false positives.

Exit gate:

- responders can reproduce the demo during the launch window;
- no bought, brigaded, or misleading engagement;
- stars are reported only as a lagging output, never as the success definition.

### Step 6 — Team and enterprise pull (only after developer pull)

Scope only what activated users pull:

- policy distribution;
- approval routing integrations;
- SSO/SCIM/RBAC;
- retention and SIEM/object-lock sinks;
- audit exports;
- support and SLAs.

Exit gate:

- named teams demonstrate retained guarded workflows;
- pricing and support boundaries are transparent;
- local core remains genuinely useful without the control plane.

## 5. Correctness gates (run every step)

```bash
bash scripts/check-claims.sh
bash scripts/check-limitations.sh
go test ./...
go vet ./...
npm --prefix playground run typecheck
npm --prefix playground test
npm --prefix playground run build
git diff --check
```

Record exact exit codes and outputs. A pasted expected output is not evidence.

## 6. Completeness checklist

Before any launch claim:

- [ ] Problem is stated at incident level.
- [ ] Beneficiary and signer are named by role.
- [ ] First action is copy-pasteable.
- [ ] Denial and allowed paths both demonstrated.
- [ ] Offline verification demonstrated.
- [ ] Honest limits visible without scrolling hunting.
- [ ] Hook-only alternative treated fairly.
- [ ] Security/update/support responsibilities explicit.
- [ ] Accessibility and responsive rendering checked.
- [ ] Generated captures remain honest and reproducible.

## 7. Usefulness metrics

Primary:

- time-to-first-denied-receipt in a fresh environment.

Secondary:

- quickstart completion rate;
- guarded paths activated;
- denied-call correctness and false-positive rate;
- decision latency;
- mandate-pack installs and remixes;
- retained guarded workflows at 30 days;
- contributor adapters and incident fixtures;
- setup-failure reasons.

Do not optimize for stars. Treat them as a trailing distribution signal.

## 7A. Kill / pivot thresholds (pre-committed)

- **Activation:** if fresh-environment testers cannot reach a first denied receipt without internal-schema help, pause distribution and fix onboarding.
- **Value:** if shadow deployments produce no denials users judge valuable, narrow the wedge or qualify out segments where hooks already suffice.
- **Friction:** if false positives block routine work at a rate users will not tolerate, tighten classification/defaults before expanding scope.
- **Latency:** publish measured decision latency; if it materially slows guarded workflows, optimize before adding harnesses.
- **Revocation:** do not claim dependable revocation until live status/expiry tests pass on the target path.
- **Commercial:** if ten qualified teams refuse both a free shadow wiring and a paid pilot conversation, treat the wedge as unproven and reposition.

## 8. Risks and non-transferables

- Consequential agent failures are high-impact but episodic; they do not repeat like login.
- A security gate is optional until a harmful incident or audit makes it necessary.
- Public receipts can leak sensitive metadata if designed carelessly; share synthetic fixtures by default.
- Policy packs can be dangerous if community-contributed without provenance and tests.
- A hosted control plane must never become a prerequisite for local protection.
- Popularity mechanics from consumer creation tools do not prove enterprise willingness to pay.

## 9. Immediate next actions

1. Finish Step 1 surface updates (README + page).
2. Re-run all gates and record evidence.
3. Adversarial-review the public claims and copy.
4. Only then prototype the signed mandate pack schema.
5. Measure activation before any launch campaign.
