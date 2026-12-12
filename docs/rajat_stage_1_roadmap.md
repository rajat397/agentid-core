# Rajat Stage 1 roadmap

**Status:** active promise/claim list for founder approval. Target claims are labeled as targets until each acceptance gate passes in code and fresh-environment runs.

## The one problem

Agents inherit broad standing credentials, so possessing a token becomes permission to act. Human intent lives in prompts and approvals that are not enforceable capabilities, and irreversible actions can execute outside the intended mandate with no independent proof afterward.

## Core promise

**Agentid is the authority broker for AI agents: it replaces standing, broad credentials with scoped, expiring delegated capabilities (status-list revocation partial) and proves every consequential use.**

Primary line:

> **Give agents scoped authority, not your credentials. Deny what exceeds it; prove the rest.**

## Claim list — target, today, gaps, acceptance

### C1. One mandate defines the agent

- **Promise:** one signed, versioned, human-readable mandate compiles into delegation, profile, tool classifications, approval routes, credential scope and evidence policy.
- **Today:** mandate is fragmented across signed delegation JSONL, validation profile, and per-tool mappings.
- **Build:** mandate schema + compiler; strict unknown-field/effect handling; dry-run diff; Git-versioned packs.
- **Accept:** a fresh checkout compiles one pack into current artifacts with no hand-editing generated files; invalid packs fail closed.

### C2. No standing credentials in the agent

- **Promise:** agents receive scoped virtual delegations; real provider/tool credentials stay in the broker/gateway and are injected only for an approved call.
- **Today:** MCP wrapper can hold downstream credentials and call connectors/HTTPS destinations; hooks are decision-only for mapped tools.
- **Build:** per-session/per-action virtual credentials, short expiry, rotation, revocation wiring, secret-manager adapters.
- **Accept:** a compromised agent environment cannot reuse a real credential outside its mandate window; revocation test passes live.

### C3. Deterministic deny before downstream

- **Promise:** out-of-mandate irreversible actions never reach downstream, including in shadow for strict consequential approvals.
- **Today:** proven on routed MCP/hook paths with signed initial and result receipts; unwrapped paths are uncovered.
- **Build:** broader gateway coverage, tool/effect classification defaults, drift and replay coverage.
- **Accept:** incident-replay suite passes allowed, denied, drift, replay and unknown-tool cases with no downstream calls on denials.

### C4. Approval binds to the exact action

- **Promise:** approval covers exact envelope digest, schema/manifest digests, resource, expiry and single-use nonce.
- **Today:** approval binding, replay keys and drift checks are implemented on routed paths; durable approval linkage and trusted-approver registry remain partial.
- **Build:** durable approval persistence, approval_id linkage in receipts, trusted approver key registry, revocation of approvers.
- **Accept:** replay, mutated-args, schema-drift and expired-approval cases all deny with verifiable receipts.

### C5. Evidence a third party can verify

- **Promise:** customer-held signed receipts/bundles verify offline without calling Agentid.
- **Today:** bundles and HTTP verification work on demo/real paths; anchoring and long-term standards remain partial.
- **Build:** evidence sinks, retention/legal hold, periodic chain anchoring, SIEM export, receipt viewer.
- **Accept:** an independent verifier checks a bundle with no vendor service and no private keys.

### C6. Cross-harness consistency

- **Promise:** one mandate follows an agent across local, cloud, CI and MCP gateways.
- **Today:** harnesses converge on shared wrapper/hook logic, but setup is per surface and config is process-local.
- **Build:** harness adapters, mandate import from existing MCP/tool configs, live profile switching, compatibility matrix.
- **Accept:** same pack produces the same verdicts across supported harnesses in fresh environments.

### C7. Trust can be promoted safely

- **Promise:** autonomy expands only from signed receipt history within proven caps; drift or incidents demote automatically.
- **Today:** shadow mode and budgets exist; promotion policy is operator-manual.
- **Build:** shadow analytics, suggested mandate tightening/loosening, periodic mandate renewal, anomaly demotion.
- **Accept:** a pack cannot promote itself; every promotion is a signed, reviewable mandate change.

### C8. Easy adoption

- **Promise:** accountless, local-first activation; one paste-in integration per harness/gateway; doctor verifies setup.
- **Today:** TRY-IT guide is executed and verified, but mandate authoring and tool mapping remain manual.
- **Build:** `init`/doctor/import, generated shadow drafts, reviewed packs, fresh-container tests.
- **Accept:** a new user reaches first denied receipt and offline verification without reading internal schemas.

## Build order

1. **Mandate pack schema + compiler** — target claim C1.
2. **Doctor + import drafts** — target claim C8; makes C1 usable.
3. **Brokered virtual delegations** — target claim C2; scope credentials per session/action.
4. **Durable approvals + trusted approver registry** — target claim C4.
5. **Revocation production wiring** — qualify C2/C4 with live status-list expiry and revocation tests.
6. **Evidence sinks and retention** — target claim C5.
7. **Harness packs and incident replays** — target claims C3/C6/C7.
8. **Team control plane** — policy distribution, SSO/SCIM/RBAC, approvals, audit sinks and support only after developer pull.

## Kill / pivot criteria

- If fresh-environment activation cannot reach first denial reliably, pause distribution and fix onboarding.
- If shadow deployments produce no valued denials, narrow or reposition the wedge.
- If false positives block routine work, tighten classification and defaults before expanding scope.
- If managed hooks plus PR review plus SIEM already satisfy target teams, qualify out honestly.
- If ten qualified teams refuse both a free shadow wiring and a paid pilot conversation, treat the wedge as unproven.

## Non-goals for Stage 1

- general agent identity provider;
- prompt-injection prevention;
- model-output quality endorsement;
- protection for unwrapped paths;
- hosted verification as a prerequisite for local value;
- star-count growth tactics.
