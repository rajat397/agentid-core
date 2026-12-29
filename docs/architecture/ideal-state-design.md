# Agentid — ideal-state system design

**Status:** Draft v1, 2026-12-12; audit pass 2026-12-13 (today/target labels
re-verified against code — see §9; supersedes interview-format draft).
Target design (ideal final state). What ships today is split out in §9;
every component below is labeled present / partial / target there.
**Method:** Hello Interview delivery framework (Stefan Mai, "System Design
Requirements Gathering" + framework breakdowns): quantified functional and
non-functional requirements first, capacity math only where it changes a
design decision, simple high-level design built endpoint-by-endpoint, then
deep dives that harden against the non-functional requirements. Blended with
the Alex Xu step skeleton and DDIA reliability discipline (idempotency over
no exactly-once claims; idempotency over delivery guarantees).
**Vision source:** `intent-work/agentid-page-revamp/PRODUCT-MEMO.md` §1–§4.
**Product form assumed:** self-hosted Go core + optional operator control
plane (see `docs/architecture/overview.md` for the shipped-slice split).
§5 mechanisms and §4.10–§4.11 details (dual-control break-glass, fleet
predicates, paging guardrails) are design elaborations by this doc, not
verbatim memo elements; everything else traces to §1–§4 of the memo.

---

## 0. Context, constraint, and customer experience

**Context.** Agents now act with production credentials through standardized
tool surfaces (MCP and equivalents), while authorization still lives in
prompts, shared tokens, and harness-local settings. Public incidents —
a coding agent wiping a production database (Replit, Jul 2025) and an
airline bound by its chatbot's unauthorized fares (Air Canada, 2024) —
prove instruction-only safeguards fail on consequential paths. Audit
regimes expecting traceable authorized-change evidence (SOC 2 CC7.2/CC8.1 — design targets, readiness evidence only; EU AI Act Art. 12 logging)
define the landscape. This design covers the authority broker that sits
between human intent and agent action (memo §1–§4); the shipped Go core
today is the decision/evidence slice (§9).

**Degree of constraint.** The core is greenfield (new product surface, no
legacy users), but four inherited constraints bind the design: (1) harness
contracts are fixed externally (Claude Code hook events, MCP JSON-RPC) —
the gate must speak them as-is; (2) downstream APIs accept whatever
credential shapes they accept (static keys to scoped tokens) — brokering
must degrade gracefully per downstream (§4.4); (3) customers' KMS/HSM and
identity providers vary — custody is referenced, never assumed;
(4) no hosted component may be required for verification, because offline
proof is a product invariant, not a feature flag.

**Customer experience (who, benefit, first run).**

| Segment | Benefit in their words | First run |
|---|---|---|
| Individual developer | "My routed agent actions can't delete prod or leak my .env, and I can see everything it did through the gate" | `mint-dev` → `config check` → `wrap` one MCP server (TRY-IT Levels 1–2) |
| Platform/security owner | "One mandate per agent, enforced centrally, sign-off before money moves" | Shadow one harness for a week (§8 step 2), then enforce |
| Auditor | "Show me who authorized this, verifiable without your service" | `evidence verify` on an exported bundle (TRY-IT Level 4) |
| Data subject / end user | "My data was touched minimally, and disputes settle in one lookup" | No setup — benefits arrive via the operator's mandate |

## 1. Requirements

### 1.1 Functional (prioritized; top 5 are the wedge)

1. **Broker scoped authority.** An operator defines one signed mandate per
   agent; the system issues only scoped, expiring, revocable authority
   inside it. Real credentials never reach the agent.
2. **Decide before downstream.** Every consequential tool call routed
   through the gate is checked against the mandate *before* execution;
   out-of-mandate calls stop with a receipted denial. (Today: MCP paths
   reject unknown tools; hook-serve gates *mapped* tools and currently
   allows unmapped ones through under the caller's own permissions —
   see §9. Closing that gap is a stated target, not current behavior.
   MCP policy-unavailable and unknown-tool denials are receipted today;
   receipt-mint failures inside Act remain unreceipted by necessity (no
   signed artifact to chain from).)
3. **Bind approvals to the exact action.** Crossing a threshold pauses with
   full context; approval arrives in the existing channel (Slack, ticket,
   IdP) and binds to the envelope digest — prompts alone never authorize.
4. **Prove offline.** Every verdict on gated paths emits a signed, hash-chained receipt a
   third party verifies from artifacts, with no vendor call. (MCP
   policy-unavailable and unknown-tool denials are receipted; unmapped hook
   tools allowed under the legacy `allow_unmapped` opt-in carry no receipt —
   §9. Sole designed no-receipt exception: spool-full read continuation,
   bounded to read effects, §4.9.)
5. **Revoke and expire structurally.** Delegations expire by construction;
   revocation propagates within the combined bound in §1.2 (bundle TTL +
   status max-age + clock skew) — that bound is a *target* (today mandate/
   profile reload requires restart; status wiring is partial — §9).

Full catalog (the five above are the wedge core; everything below is
first-class scope, phased in §8):

*Intent & policy* — mandate-as-code in Git with shadow simulation of
changes (§4.13); dual-signature widening governance; scheduled
mandate-review reminders (recertification; not certification of the
product); intent linting (over-broad patterns warned at compile).

*Discovery & classification* — tool discovery + effect classification
(unknown consequential → approval/deny); signed registrations; drift
reclassification (§4.3/§4.14).

*Brokerage* — just-in-time scoped leases from vault references; per-call
credential injection where scoped tokens are impossible; lease revocation
(§4.4).

*Approvals* — channel-native approvals (Slack/ticket/IdP) bound to the
envelope; fatigue budgets + paging-rate guardrails; break-glass with
dual control and post-hoc review (§4.5).

*Evidence* — receipt spool/sinks (object/WORM/SIEM), scheduled anchoring,
retention + legal hold mechanics, erasure-as-tombstone (§4.7/§4.8);
shareable incident-replay packs (§4.7).

*Revocation & lifecycle* — status-list distribution with bounded
staleness, approver-key revocation (§4.5), key rotation ceremonies.

*Developer experience* — doctor/import of existing harness/MCP configs
into shadow drafts (dry-run first); by-harness quickstarts; mandate
template library; coding-agent-assisted setup under user approval
(§4.15).

*Delegation depth* — multi-hop attenuation for subagent chains (§4.10);
autonomy promotion/demotion from receipt history under human sign-off
(§4.11).

Explicit non-goals: identity provider, prompt/content guardrail, LLM judge,
general observability/APM suite (decision/audit telemetry in §4.12 *is* in
scope), hosted CA/TSA. Deterministic checks only. Non-user
today (stated plainly, memo §4.1): a single developer in an interactive
laptop session — harness gates may suffice there.

### 1.2 Non-functional (quantified)

| Quality | Requirement (quantified where it drives design) |
|---|---|
| Latency | Gate decision p95 < 25ms local (deny path measured p95 8.4ms, §4.1); allow path adds downstream time, reported separately, never hidden inside gate latency (target reporting; no allow-path harness shipped — §9 benchmarks row) |
| Availability semantics | Fail closed on policy-unavailable (block + receipt); break-glass is an explicit, expiring, audited exception — never silent fail-open. Design target: decision path 99.9%/month per replica set (target, not measured; error budget = the 0.1% monthly allowance — burn pauses shadow→enforce promotions per §8 gate, owner: operator); mandate plane replicated via Git |
| Consistency (CAP) | Mandate/config plane: CP (signed, versioned, Git-backed; stale config rejected by digest). Decision path: available under partition with bounded staleness — gates pin the highest-version signed bundle at/above the configured digest floor; older bundles reject once the floor advances (no silent divergence). *Today:* no mandate-bundle TTL exists in the wrapper path (config/profile loaded at startup — restart/reload required, §9); `ExampleProfile` sets status max-age 60s and clock skew 30s where a status lookup is wired; the library `PolicyCache` slice is tests-only and defaults max-age 5m when unset. *Target defaults:* bundle TTL 15m, status max-age ≤5m, clock skew ≤30s → combined revocation-visibility bound ≤ ~20.5m (15m + 5m + 30s; tunable per mandate; the target deliberately trades freshness for availability — stated choice; design target, not a measurement, and no combined bound is claimed for today) |
| Durability | Target: receipts are the system of record — append-only, spool-then-sink; ack point = fsynced spool append, after which loss must be *detectable* (sequence gaps) and bounded to the flush window (sink lag target ≤60s of receipts; spool disk/host loss inside that window is the stated residual risk, §4.9); silent loss tolerated: none. At the spool bound consequential actions fail closed instead of accepting unspooled work. Today: in-process ledger plus an unwired `SQLiteLedger` library slice (partial); spool-then-sink is target (§9) |
| Security | Enforcement outside the agent process; credentials brokered, never handed over; approvals bound to envelope digests; packs signed with provenance |
| Privacy | Receipts carry refs/digests, never secrets or raw payloads; subject refs pseudonymous by default |
| Scale targets | 1 org → thousands of agents; 10k–100k consequential actions/day/org (§1.3); decision path stateless and horizontally replicable |
| Compliance | Evidence maps to SOC 2 CC7.2/CC8.1 and EU AI Act Art. 12 logging as design targets, readiness evidence only — receipts support audits, they do not constitute compliance |
| Observability | Every decision emits metrics + receipt-bound trace context; deny reasons, approval latency, spool depth, anchor staleness are first-class signals (§4.12) |
| Cost | Customer-borne infra only (object storage at §1.3 volumes; signer compute in §4.16); no per-decision vendor meter — safety decisions are never surprise-metered (memo §4.6) |

### 1.3 Capacity estimation (only where it changes design)

- **Receipt volume drives storage design.** Measured on the demo bundle
  (2026-12-12, compact JSON): dual-signed receipts ≈6.1–6.4 KB, primary-only
  ≈1.6–1.9 KB. At 10k/day: ≈61–64 MB/day dual-signed (≈22 GB/yr) or
  ≈16–19 MB/day primary-only. At 100k/day: ≈610–640 MB/day dual-signed
  (≈223–234 GB/yr) or ≈160–190 MB/day primary-only (≈58–69 GB/yr) —
  before lifecycle tiering; signature bytes are near-incompressible, so
  compression is not the lever, tiering is. Consequence:
  receipts go to customer-owned append-only object storage with a metadata
  index; anchoring is periodic (batched head), never per-action.
- **Signature cost drives the deny path.** ES256 verify is cheap; ML-DSA-65
  verify is the expensive leg. Consequence (decided target D3; shipped
  today: synchronous dual-sign on library/demo paths): PQ verification is
  batched/async on the evidence plane; the hot decision path verifies
  primary signatures synchronously and records PQ verification as a
  receipt-persist step with its own latency line (§4.1).
- **Approval queues are human-bound, not compute-bound.** Threshold paging
  volume is capped by mandate budgets; consequence: approval service is
  low-QPS, optimise for correctness (binding, expiry) over throughput.
- **Evidence anchors (memo §4.8, secondary-sourced — not measured here).**
  Battery survey: n=100 enterprise CXOs, 33% agentic AI in production, +48%
  planning within 12 months (enterprise sample — not all startups, not
  spend authority). Jellyfish: ~20M merged PRs across ~1,000 companies,
  autonomous agents <0.2% of merged PRs (fully autonomous production action
  still rare). Monte Carlo 2026 / CSA Jan 2026 vendor surveys: directional
  only. Denominators travel with the numbers or the numbers do not ship.

## 2. Core entities and API surface

Entities (fields that matter to the design; ids/digests everywhere):

- **Mandate** — `id, principal, agent_id, environment, purpose,
  allow{systems, effects, caps}, require_approval[], deny[],
  data_classifications[], session_scope, break_glass, approver_registry,
  expires_at, retention, version, signature, prev_version_hash`
  (Git-versioned, signed).
- **Delegation** — `id, subject, actor, parent_id, constraints (permissions
  + typed predicates), issued_at, expires_at, issuer kid, signatures[]`.
  Children only attenuate; never outlive parents.
- **ToolRegistration** — `harness_id, tool_name, effect_class
  (read|write|spend|deploy|delete|export|privilege), api_scopes,
  schema_digest, discovered_at, classification_source (auto|operator)`.
- **Envelope** — canonical action: `action, system, resource, attributes,
  actor, delegation_id, nonce, digest`. Agent-supplied authority fields
  are never trusted; the gate builds the envelope from operator mappings.
- **ApprovalRequest / Approval** — `id, envelope_digest, obligation
  (threshold hit), approver_role, context, expires_at; approval adds
  approver identity + signature`. Expired or mismatched approval = deny.
- **Receipt** — `id (= body digest), prev_hash, delegation_id, envelope
  digest (carried in decision; presence/length checked today, full
  recompute from the retained original envelope is partial — see
  `docs/LIMITATIONS.md` hard blockers), decision, outcome, profile digest,
  signatures[]`. Shipped outcome statuses: `allowed_pending` (pre-downstream),
  `blocked` (validation-fail), and result receipts
  `succeeded`/`failed`/`not_executed`. Target adds `unknown` (§4.6) and
  `pending_pq` (§4.1; verdict `valid_primary_pq_pending` shipped for receipt verify + bundle leg report + late attach; async queue/drain pipeline shipped — §9).
  Hash-chained per fleet. Signatures are excluded from the body digest, so
  a late PQ signature would append without changing the receipt id (§4.1).
- **AnchorStamp** — `head_hash, head_seq, tsa_url|bucket signer, gen_time,
  response/signature`. Binds a chain head at a point in time.
- **StatusList** — signed revocation bitmap + `valid_until`; consumers
  enforce max-age (§4.9).
- **VirtualCredentialLease** — `lease_id, tool/system, scopes, issued_at,
  ttl (minutes), revoked_at`. Short-lived credential the broker injects
  at call time; the agent never sees the long-lived secret.

APIs (gate = data plane; control plane in brackets):

- `POST /v1/pre-tool {tool_name, tool_input}` → `{allow, receipt_id,
  reason?, approval_request_id?, shadow_verdict?}` (exists today)
- `tools/call` MCP passthrough with same decision core (exists today)
- [`POST /v1/mandates/compile` → signed bundle + simulation report]
- [`POST /v1/tools/register` / discovery sync per harness]
- [`POST /v1/approvals` (webhook in), `GET /v1/approvals/{id}`]
- `POST /receipts/verify`, `GET /v1/keys` (exist today; the API catalog
  table below is canonical if this list and the table ever diverge)
- [`POST /v1/status/publish`, lease issue/revoke internal to broker]

**API catalog** (shipped = in Go core today; target = this design):

| API | Purpose | Status |
|---|---|---|
| `POST /v1/pre-tool` (hook-serve) | Pre-tool decision for any framework callback | Shipped (mapped tools) |
| MCP `tools/call` via `wrap` / `mcp-serve` | Gate + broker for MCP servers | Shipped (mapped tools) |
| Claude Code `PreToolUse` hook (stdio) | Native Claude Code wiring | Shipped (mapped tools) |
| `POST /receipts/verify`, `GET /v1/keys`, `/healthz`, `/metrics` (metrics when caller mounts it) | Offline verification surface | Shipped |
| `evidence export/verify` (CLI) | Bundle creation + offline verification | Shipped |
| `POST /v1/mandates/compile` + simulate | Mandate → signed bundle + would-deny diff | Target (§4.13) |
| `POST /v1/tools/register` (+ discovery sync) | Signed tool registrations | Target (§4.3) |
| `POST /v1/sessions` | Spawn-time binding → lease set | Target (§4.14) |
| `POST /v1/approvals`, `GET /v1/approvals/{id}` | Channel approval lifecycle | Target (§4.5; mechanics shipped in library) |
| `POST /v1/status/publish` | Status-list distribution | Target (tokens shipped) |
| `agentid doctor` (CLI) | Import existing configs → shadow drafts, dry-run | Target (§4.15) |
| `agentid mint-dev` (CLI) | Local dev keys + delegation + profile + config | Shipped |

## 3. High-level design

```
                        ┌──────────── CONTROL PLANE ────────────┐
                        │  Mandate repo (Git, signed versions)  │
                        │  Compiler ──► signed policy bundles   │
                        │  Doctor/import · shadow simulation    │
                        └──────────────┬────────────────────────┘
                                       │ signed bundles (digest-pinned)
┌─────────┐   tools/call   ┌───────────▼────────────┐   scoped lease   ┌──────────┐
│  Agent  │ ─────────────► │  GATE (data plane)     │ ───────────────► │ Downstream│
│ (no     │   envelope     │  verify chain · policy │  brokered cred   │  tool/API │
│  secrets)│ ◄───────────── │  predicates · replay   │                  └──────────┘
└─────────┘   allow/deny   │  approval check · drift │
                           └──┬───────────────┬─────┘
              approval needed │               │ receipt (signed, chained)
                   ┌──────────▼─────┐   ┌─────▼──────────────────────┐
                   │ Approval svc   │   │ EVIDENCE PLANE             │
                   │ Slack/ticket/  │   │ spool → object/WORM + index│
                   │ IdP webhook    │   │ anchor batching · SIEM sink│
                   └────────────────┘   │ status-list publisher      │
                                        └────────────────────────────┘
```

Walk-through (endpoint-by-endpoint, per the framework):

1. **Define/compile** — operator commits a mandate; compiler emits
   delegations + profile bundle + tool classifications as one signed,
   digest-pinned bundle; shadow simulation reports would-deny diffs.
2. **Discover** *(target; shipped: manual mapping, §4.14)* — harness/gateway
   registers tools; classifier assigns effect classes from schemas + API
   scopes; unknowns default to approval-required (never silently read-class).
3. **Decide** — gate builds the envelope from operator mapping, verifies
   chain signatures + attenuation + expiry + status, evaluates typed
   predicates (caps, windows, budgets), checks drift (schema/manifest
   digest), consumes replay key (§4.6 today/target split), then either
   denies (receipt, no downstream), pauses for approval, or brokers a
   scoped lease *(target; shipped: wrapper-held credentials, §4.4/§9)* and
   calls downstream, appending a result receipt.
4. **Approve** *(target channel integrations; mechanics shipped in library,
   §4.5)* — threshold hits create an ApprovalRequest bound to the envelope
   digest; approval via existing channel returns a signed, expiring
   approval; gate re-verifies digest match before proceeding.
5. **Prove** *(target spool/sinks; shipped: local chain + offline verify,
   §9)* — receipts spool locally, flush to sinks, index for query; anchor
   stamps batch chain heads periodically; auditors export bundles and
   verify offline (`evidence verify`, `/receipts/verify`).

## 4. Deep dives

### 4.1 Decision-path latency budget

Breakdown target (deny path, local): HTTP+loopback ~0.5–1ms (client
overhead included in the measurement) · parse+canonicalize <1ms · chain
verify (ES256) ~1ms · predicates/status <1ms · receipt sign+persist ~2–8ms
(dominates; PQ dual-sign measured inside it). Measured baseline (2026-12-12,
`tools/benchgate`: Go client, sequential loopback POSTs to hook-serve with
a mint-dev config, purchase_ads $1500 deny payload, 10 warm-ups excluded,
n=200, nearest-rank percentiles, AMD Ryzen 3 3250U laptop; raw result in
`intent-work/agentid-page-revamp/benchmark-2026-12-12/`): p50 4.0ms /
p95 8.4ms. Mitigations if PQ signing grows teeth: sign primary
synchronously (execution gates on primary-signature persistence), PQ-sign
asynchronously. A receipt whose PQ leg is pending carries outcome
`pending_pq` and verifies as `valid_primary_pq_pending` — **never** plain
`valid`. Bundle verify reports both legs distinctly. The receipt body
digest never changes when the PQ leg lands: signatures are excluded from
the body (see `Receipt.Body`), so the PQ signature appends as a separate
signature record bound to the same receipt id.
*p95 is the budget metric; max is reported, never hidden.*
Measurement integrity: the baseline above is a single sequential loopback
client, one deny payload, n=200 (10 warm-ups excluded) on one laptop — it
supports the local deny-path budget only. It is not an allow-path,
concurrent-load, or production-signer measurement, and no production-wide
denominator is claimed from it. The downstream-included allow-path latency
budget is TBD-with-owner (evidence-plane; needed before §8 step 5).

### 4.2 Mandate compiler and GitOps rollout

Mandate YAML (memo §4.2 shape) compiles deterministically to: delegation
chain roots, validation profile, tool classifications, approval routes,
lease policies. Bundle is signed and content-addressed; gate pins bundle
digest. Rollout: PR → shadow simulation (replay recent receipts against
proposed bundle, report would-deny/would-allow diffs) → merge → distribute.
Rollback = previous bundle digest, permitted only while at/above the
configured digest floor (§4.13 governance). This is the piece
that replaces today's three hand-authored files.

### 4.3 Tool discovery and effect classification

Per harness/gateway: enumerate tools, hash schemas, classify by effect
using schema signals + underlying API scopes. Governance: an override is
a signed mandate-version change, never a side-channel edit. Auto-classified
consequential effects (spend/deploy/delete/export/privilege) carry a floor:
no downgrade below approval-required without dual control (mandate owner +
security approver role), and every override is recorded as a signed
registration with provenance. New/changed tools (digest drift) re-enter as
unknown → approval-required until classified. Classification is data
(signed registration), not code — new tools inherit policy without gate
upgrades (the R15 property: policy follows the agent, not the tool list).

### 4.4 Broker and just-in-time credentials

Long-lived secrets live in the customer's vault/KMS; the gate holds only
references. Per call (or short session), broker mints a scoped lease
(session-scoped tools reuse one lease per system until expiry/revoke —
shipped, `session_scoped` mapping flag; lease metadata persists
optionally via `broker_dir` (secrets never on disk; re-resolved via
provider after restart)):
system-scoped, action-scoped, TTL minutes, single-purpose token/credential
where the downstream API allows it. Revocation = lease kill + status-list
entry; blast radius bounded by TTL even if revocation propagation lags.
Where downstreams only accept static keys, the gate injects at call time
and the agent still never sees the secret (today's PEP shape). Secret
sourcing is a provider ladder shipped today: env → files → external
command (validated names, no shell) → HashiCorp Vault KVv2 over HTTP
(`broker_secret_source: vault`, token from `VAULT_TOKEN` env) → AWS
Secrets Manager (`awssecrets`, stdlib SigV4) → GCP Secret Manager
(`gcpsecrets`, OAuth bearer) → chained fallthrough (`chain`: env → file → command → vault → aws → gcp,
cloud providers included only when explicitly configured), selected by
`broker_secret_source` config. Native cloud KMS SDKs remain target
(zero-dependency constraint; command/HTTP provider seams are the
integration points).
*Status:* wrapper-held static secrets on routed paths plus an opt-in
lease broker (`"broker": true`) issuing per-call scoped leases resolved
through the provider ladder above are shipped (§9); leases survive
restart only as metadata when `broker_dir` is set (secrets re-resolve
lazily, never persisted).

### 4.5 Approval workflow

Requests carry full context (envelope, mandate clause hit, amount/effect,
requester identity) into Slack/ticket/IdP. Approval binds: approver
identity + signature + envelope digest + short expiry (minutes). Expired,
mismatched, or wrong-role approvals deny. Fatigue budget: mandate caps
auto-approve routine volume; paging rate is a reported metric with an
alert threshold — if humans rubber-stamp, the mandate (not the humans)
gets tightened. Break-glass: pre-authorized emergency class with dual
control + mandatory post-hoc review receipt. Approver keys live in the
same status scope as delegations: signatures from a revoked approver key
reject at verification, and the trusted-approver registry rotates with
the mandate bundle (roadmap C4).
*Shipped today:* in-memory `ApprovalWorkflow` (default expiry 15m) with
optional single-use consumption in a separate durable store namespace;
requests themselves are not persisted and trusted-approver checking is
opt-in/production-wired only (`docs/LIMITATIONS.md` F2/S2-06). Slack/ticket/
IdP delivery is target (§9).

### 4.6 Replay and downstream idempotency (honest boundary)

Gate consumes a used-key per consequential action (nonce + envelope
digest, TTL ≥ approval window) so the same approval cannot execute twice.
*Today:* consumption is mutex-serialized in memory by default, with optional
durable markers/stores in separate namespaces; a nil ledger disables replay
protection (`docs/LIMITATIONS.md` F2). Durable-always consumption is target.
Downstream execution itself is at-least-once from the gate's viewpoint.
*Today* the gate forwards **no** downstream idempotency key (none exists in
the shipped code path) and records outcome receipts
(succeeded/failed/not_executed) after the call; therefore retry-after-unknown
is downstream-dependent and callers must not auto-retry consequential calls.
*Target:* forward a receipt-derived idempotency key where the downstream
supports it. No atomic cross-system claim is made anywhere; an `unknown`
outcome state for reconciliation (not a silent retry) is target — it is not
a shipped receipt status (§2).

### 4.7 Receipt pipeline and evidence sinks

*Target pipeline* (shipped today: local in-process chain; `SQLiteLedger` is
an unwired partial library slice — §9). Write path: append to local chain →
spool → flush to (a) object storage (WORM-capable bucket), (b) metadata
index (Postgres/SQLite-class), (c) optional SIEM/stream sink. Backpressure:
spool bound with alerting; gate continues deciding while spool space remains
(receipts spool durably on local disk — decision availability never waits on
sink latency beyond spool-append), and fails consequential actions closed at
the bound (§4.9). Retention and legal hold are per-mandate policy executed by the sink
lifecycle (owner: customer platform team — object-lock plus a signed hold
manifest; erasure = tombstone receipt + re-anchor of the successor head,
never deleting a chain link; the shipped erasure-planner slice plans
exactly this). Shareable incident-replay packs (memo §4.2/R24) export from
this plane: sanitized receipt chain + mandate bundle + reproduction
script, secret-free and safety-reviewed before sharing. Each pack also
carries a short decision narrative (hypothesis, what was tried, what failed)
so the debugging trail compounds as a design asset instead of evaporating
into chat (target).

### 4.8 Anchoring

Batch cadence (e.g. hourly/daily per fleet policy): anchor chain head.
Shipped: `agentid anchor` one-shot + `--interval` loop with head-change
dedupe (unchanged heads skip appends) and transient-error tolerance
(loop logs and continues; SIGINT/SIGTERM stop gracefully); scheduling
itself stays ops-side.
Today: RFC 3161 request/response plumbing ships with a local/mock TSA, the
customer bucket-signer flavor ships, and CMS verification ships two ways:
external `openssl ts -verify` (legacy path) and in-process
`VerifyTimestampRespCMS` (imprint + messageDigest + CMS signature +
optional pinned-root chain at genTime; verified against a real Sectigo
response fixture). Pinned-CA provisioning/rotation/revocation for
external TSAs remains target per `docs/LIMITATIONS.md` hard blockers.
Anchor outage delays stamps, never decisions; staleness is a reported
metric. Anchoring proves existence/integrity over time; it is not a
per-action timestamp service.

### 4.9 Failure matrix (chosen semantics, stated plainly)

Spool/sink rows are target semantics (§4.7); shipped-path exceptions are
stated per row — a row never reads as shipped behavior unless it says so.

| Failure | Behavior |
|---|---|
| Policy bundle unavailable / unparseable | Fail closed: deny. Receipted denial shipped: MCP policy-unavailable mints a signed denial receipt and returns its id. Shadow still blocks only strict consequential (S2-01); other shadow verdicts forward (§9) |
| Unmapped tool on hook surface | Today: allow under the caller's own permissions, no receipt (stated gap, §9). Target: mapped-or-denied / approval-required |
| Mandate expired | Consequential effects fail closed until scheduled mandate review completes (§4.13); expiry is structural in shipped delegations |
| Approver key revoked / unknown kid | Approvals signed by that key reject at verification; threshold actions deny (§4.5) |
| Stale signed bundle within TTL | Decide on last-good bundle; staleness metric + alert; past TTL → fail closed |
| Status list stale beyond max-age | Fail closed for write/spend effects; reads may proceed per mandate policy |
| Approval service down | Threshold actions deny (no approval, no execution); routine in-mandate work unaffected |
| Sink down | Target spool: spool locally, alert at bound; decisions continue until the bound. Today no sink pipeline exists (§9) |
| Spool full (bound reached) | Fail closed for consequential actions: deny (no spool slot, no execution — never drop a receipt silently). Reads may continue per mandate policy, without receipts: stated exception bounded to read effects only |
| Spool disk/host loss | Acked-but-unsunk receipts within the flush window (target ≤60s, §1.2) are at risk; sequence gaps in the chain make loss detectable, anchors bound the tamper-evidence claim after loss. Sizing/flush interval is an ops parameter per deployment |
| KMS/HSM down | No downstream execution until the primary signature is persisted (pending-PQ may lag, pending-primary may not). While the signer is down no *signed* receipt can be minted: today this surfaces as a receipt-failed error with no receipt. Target: queue an unsigned decision record locally and sign on recovery, chain gap evident until then (owner: evidence-plane, TBD — Appendix) |
| TSA down | Anchoring queues; staleness reported. No decision-path impact |
| Clock skew | Budgets/skew windows in profile; expired-by-clock approvals deny; anchors make skew evident after the fact |
| Gate process down | Agents lose brokered access by construction (no ambient fallback credential exists to fall back to) |

### 4.10 Multi-agent attenuation

Subagent delegations are children: permissions ⊆ parent, expiry ≤ parent,
budgets sum against the root mandate. Every hop re-verifies chain +
status. Blame assignment is mechanical: receipt chain names each hop's
delegation id. Fleet-level invariants (total fleet spend) are root-mandate
predicates (`sum_max` class), evaluated at the root budget key.

### 4.11 Autonomy promotion from receipt history

Trust ladder (memo §4.4): sandbox → read-only → local writes → external
reads → approved consequential writes → narrowly autonomous production.
Promoting an agent up it requires: sufficient receipt
history inside current bounds, false-positive/deny-quality review in
shadow, and human sign-off recorded as a mandate version. Demotion is
automatic on violation signals (drift, replay attempts, budget abuse).
Promotion never happens from prompt text or self-reported
confidence. Gates shipped on the CLI: `--min-receipts` floor and
optional `--shadow-report` whose SHA-256 is stamped into the
PromotionRecord. Evidence base shipped: `agentid receipts summary --sink DIR` tallies
per-action outcomes over a chain-verified sink ledger, and
`agentid receipts promote` stamps a PromotionRecord (approver, stage,
receipt count, sink head) onto a version-incremented mandate copy —
chain-invalid or empty sinks refuse. Dual-signoff (distinct
co-approver) and canary windows stamp into the record (slice F);
canary evaluation shipped via `receipts monitor` (pass/breach/pending verdicts vs pre-promotion baseline); breach-triggered rollback restore shipped behind explicit `--rollback-to`/`--out` flags (evaluated mandate never mutated; scheduling is operator-side).
Quantified promotion bars (minimum receipt counts, max false-deny rate per
rung) are TBD-with-owner (control-plane owner; needed before §8 step 6) —
no numeric bar is claimed in this doc.

### 4.12 Observability

Metrics: decision latency histograms (by outcome), deny-reason counts,
approval latency + paging rate, spool depth/sink lag, anchor staleness,
classification drift events. Traces: OTel spans per action bound to
receipt ids (span projection shipped, DEVELOPMENT status; live emission
shipped MVP: opt-in `otel_endpoint` POSTs one OTLP span per decision,
best-effort async; page example remains a static demo).
Dashboards answer: "what did agents almost do this week, and what did
humans approve?" Trial/shadow metrics count *exposed* (actually gated)
actions only; unmapped surface is reported as a separate coverage
denominator, never merged into shadow verdict rates. Product metrics
(separate from ops metrics, memo §4.7): time-to-first-denied-receipt,
time-to-first-guarded-prod-path, auditor verify time (baselines
TBD-with-owner: product owner at pilot kickoff — no baseline claimed here).

### 4.13 Intent → enforceable policy pipeline

The mandate is where human intent becomes machine-enforced authority.
This pipeline is the product's front door: if defining intent is hard,
nothing downstream matters (R17/R18).

**Intent sources (all converge on one mandate document):**

1. **Authored mandates** — YAML in Git, signed per version (the canonical
   path; R18 shape).
2. **Generated drafts** — natural-language description → LLM-assisted
   draft mandate. Safeguards: provenance label (`generated`) survives into
   the signed mandate metadata; generated approvers, credentials, and
   downstream URLs are rejected at compile (a draft may propose policy,
   never identities, secrets, or endpoints); a human reviews the
   compiled diff and signs before anything enforces.
3. **Imported configs** — existing hook/MCP/harness configs are parsed
   into draft classifications + a draft mandate (doctor/import, §4.15).
   Imports are secret-scanned and URL-screened against the mandate's
   declared systems before classifications are proposed (an imported
   downstream URL feeding a lease policy is an exfiltration path if
   unscreened, §4.4); the operator confirms effect classes before
   anything enforces.
4. **Incident-derived proposals** — clusters of denials (or near-miss
   approvals) generate mandate-change PRs with simulation diffs attached
   (§4.2), so policy learns from receipts instead of folklore. Guardrails:
   human review is mandatory (never auto-merge), at most one open
   proposal per agent (anti-fatigue, §4.5), and proposals carry the
   `incident-derived` provenance label into the signed version.

**Change governance.** *Widening* is defined semantically over the
compiled authority diff — any change that adds a (system, effect)
permission, raises a cap/budget/window, extends expiry, swaps an
approver to a less restrictive role, removes a deny entry, loosens a
data classification, or widens session scope. Widening requires dual
signatures (mandate owner + security approver role); narrowing (the
exact inverse diff) takes one. Approver == requester and a missing
mandate expiry are **compile errors**, not warnings. The §4.2 rollout
path inherits this classifier (signature count follows diff class);
§4.3's classification-downgrade floor is the same rule at tool level.
Rollback to a previous bundle digest is permitted only while that
digest is at/above the configured floor; revoking a compromised bundle
advances the floor past it, and the floor exception itself is a signed
mandate version naming the designated safe bundle.

**Intent representation.** One versioned document per agent:
`principal, agent_id, environment, purpose, allow{systems, effects,
caps/budgets+windows}, deny[], require_approval[] (effect/amount →
approver role), data_classifications, session_scope, expires_at,
retention, break_glass, approver_registry, version, signature,
prev_version_hash` (§2). Versions chain by hash, so
mandate history itself is tamper-evident. (Change governance — widening
classifier, dual signatures, compile errors — is defined above.)
Signing shipped: `agentid sign` emits a signed envelope (canonical
mandate map + ES256 signature, kid `mandate_signer`); `compile
--require-signed --trusted-signer <pub.pem>` verifies before emitting
a bundle (tampered/unsigned/wrong-key rejected, integration-tested).
Unsigned mandates still compile without the flag (back-compat); signed
without a trusted signer warns unverified.

**Compilation (deterministic).** Parse → schema-validate → resolve
references (approver registry, tool registrations) → emit delegation
chain roots, validation profile, effect classifications, lease policies,
approval routes, status references → sign bundle → emit a human-readable
diff report. Invariant: same mandate + same registry versions ⇒ identical
bundle digest (golden-vector tests pin this). *Bundle digest* is defined
as SHA-256 over the canonical unsigned bundle body — signatures and
`issued_at` excluded — which is what makes the invariant hold despite
randomized ECDSA/ML-DSA signatures. This deliberately *diverges* from
`Receipt.Body`, which includes `issued_at` because receipt time is
evidentiary, and from the shipped library `PolicyBundle`, whose signed
body includes `issued_at`: mandate-bundle digest ≠ PolicyBundle digest,
and the two must not be conflated. Registry
resolution is sorted-by-id canonical, and the approver-registry version
is pinned in the bundle header (part of the signed body). Compiler errors are
lint-style with exact locations; warnings flag over-broad intent
(allow-all effects, missing deny list, single approver for fleet-wide
mandates). Missing expiry and approver == requester are compile
errors per governance above, not warnings.

**Simulation before enforcement.** Candidate bundles replay a recent
receipt window: would-allow / would-deny diffs, budget impact, and
false-positive preview are reported before rollout. The replay window is
production-weighted by construction (actual receipt frequencies, not suite
case counts), consumes only receipt-time fields (no post-incident labels —
spoiler-controlled backtest), and the versioned replay packs (§4.7) form
the golden set a candidate bundle must keep critical-effect false-denials
at zero against (§8). Promotion gates (design-target defaults, tunable per
mandate; no production measurement yet): simulation clean of critical-effect
false-denials and would-deny diff ≤5% of consequential actions in the
window → canary on one harness/workspace for ≥24h → fleet. Rollback
trigger: deny-rate >2× pre-change baseline sustained 1h, or any
critical-effect false-deny. Replay semantics: stateful predicates
(windows/budgets) replay anchored to each receipt's `issued_at` in
receipt-time order — never to wall-clock now; approvals are not consumed
during simulation (shadow evaluation only). Blind spots, stated plainly:
(a) simulation sees only receipted (gated) actions — unmapped/unknown
surface produces no receipts today (§9), so diffs understate exposure
there; (b) receipts carry refs/digests plus resource attributes (§1.2
privacy stance), so replay cannot re-derive envelope fields receipts
don't carry. Rollback is the previous bundle digest subject to the §1.2
floor rule (governance paragraph above).

**Runtime.** Gates pin bundle digests and swap bundles atomically;
per-agent scoping means one agent's mandate change never perturbs
another's. Tool-schema drift or mandate expiry re-opens classification
(§4.3/§4.14); expired mandates fail closed for consequential effects
until the owner completes scheduled mandate review (recertification; not certification of the product). Worked miniature — the memo's R18
mandate, verbatim:

```yaml
agent: support-refund-agent
principal: acme-support
environment: production
allow:
  systems: [stripe, zendesk]
  effects: [read, write]
  refund_usd: 500
  monthly_spend_usd: 10000
require_approval:
  - action: refund
    above_usd: 500
    approver: finance-lead
  - effect: production_write
    approver: on-call-platform
deny:
  - delete_production_data
  - export_customer_database
  - grant_admin_access
expires: 2026-12-31
session_scope: ticket-batch
evidence_retention: 7 years
```

Field mapping: YAML keys `agent/expires/evidence_retention` map to
entity fields `agent_id/expires_at/retention` (§2); `allow.refund_usd`
maps to caps; the refund action's spend effect is inferred from the
tool registration (send-money/refund semantics in the registered
schema, §4.3) — inference rule stated here, not assumed. Compiled
artifacts (illustrative output of the §4.13 pipeline): (1) root
delegation — permissions `support.ticket.lookup@zendesk`,
`support.refund@stripe` (inferred from tool registrations), predicates
`max` 500 USD per refund, `sum_max` 10000 USD/month, `cosign_above` 500;
(2) profile bundle (ExampleProfile shape, predicates pinned above);
(3) classifications — lookup=read, refund=spend, production_write=
approval-required; (4) approval routes — finance-lead (refund >500),
on-call-platform (production_write); (5) lease policies — Stripe/Zendesk
scoped tokens via broker references, TTL per session_scope; plus expiry
2026-12-31 and 7-year retention carried into sink lifecycle (§4.7).
One intent file → five artifacts, instead of today's three hand-authored
files whose consistency is the operator's problem.

### 4.14 Single plug-in architecture (one wiring per agent, not per tool)

R15/R16: users will not wire hundreds of tools individually. The adoption
unit is one harness, gateway, broker, or workspace: plug Agentid in
there once, and every tool that runtime can reach inherits the mandate.
Tools come and go; the mandate stays.

**Plug surfaces:**

| Surface | How it plugs in | Tools covered | Status |
|---|---|---|---|
| MCP stdio proxy (`wrap`) | Gate sits between agent and child MCP server | **Mapped tools only today** — unmapped child tools are denied (`-32601`); classification is the operator's static config (auto-classification at registration is target) | Shipped (mapped-only) |
| MCP HTTP gateway (`mcp-serve`) | Same decision core over HTTP | Every mapped tool on the gateway | Shipped |
| HTTP hook (`hook-serve /v1/pre-tool`) | Any framework callback POSTs the intended call | Mapped tools gated; unmapped allow by default, deny under opt-in `strict_unmapped` (also in shadow) | Shipped (opt-in strict) |
| Claude Code hook (`PreToolUse`) | Native hook event → same adapter | Mapped tools; decision-only (unmapped fall through by default — labeled; `strict_unmapped` opt-in denies, incl. shadow) | Shipped (opt-in strict) |
| In-process library embedding | Agent imports a thin client that calls the local gate | Custom agents without MCP/hooks | Target |
| Egress/credential sidecar | Forward proxy + credential injection for API-first agents | HTTP APIs the agent can reach | Target (scoped; no TLS-break claims) |

**Session binding (target mechanism).** A harness spawn hook calls
`POST /v1/sessions {mandate_id, agent_id}` and receives the lease set;
subagent spawns inherit via the delegation chain presented at first call.
Harnesses without spawn hooks bind at their first mapped call. Harnesses
that never touch the gate cannot be bound until a spawn surface exists
(open question). Shipped today: binding is implicit in the wrapper
config's delegation chain (§4.10); there is no spawn integration.
Subagents inherit an attenuated subset through the delegation chain —
the plug point follows the chain, never multiplies per tool. Switching
harnesses reuses the same mandate: doctor re-emits wiring for the new
surface; intent is authored once (§4.13). Caveat: the `wrap` child
process inherits the parent environment by default today — scrubbing
ambient credentials from child env is part of the target binding.
**Per-surface failure behavior (target):** hook binary absent → harness
proceeds under its own permissions (gap, §9); wrap child dies mid-call →
`unknown` outcome path (§4.6); gateway partition → §4.9 TTL rules apply.

**Dynamic churn.** A tool appearing mid-session registers asynchronously:
**all unclassified effects are approval-required until classified**
(conservative default — "unknown effect" is exactly what classification
has not yet determined, so it cannot be treated as read). Shipped
behavior differs per surface (§9: MCP denies unknown tools outright,
hooks allow unmapped) — that gap is the target fix. Schema-digest drift
re-opens classification under the §4.3 override floor. Removed tools
tombstone their registrations.

**Placement tradeoffs (vs the §1.2 <25ms p95 budget).** In-process:
~0ms transport, but enforcement shares the agent's trust domain (weakest
boundary). Sidecar: loopback transport (~0.5ms per §4.1 baseline), strong
boundary, one deploy unit per host. Gateway: central enforcement for
fleets, one wiring per workspace (default recommendation); network RTT is
expected to dominate its latency share — unmeasured here, measure per
deployment. The
mandate layer is identical across placements — that portability is the
product property.

### 4.15 Developer experience and the individual-developer path

Enterprise sign-off is the expansion motion; developer activation is the
wedge (R11/R19–R28). An individual developer must get value in their
regular operations within minutes, with no account, card, or server.

**Indie quick-setup (target: first denied receipt in minutes on the
TRY-IT Level 1 path — no per-machine timed artifact is published; measure
yours):**

```bash
# signed release (docs/reference/install.md) or:
go install github.com/rajat397/agentid-core/cmd/agentid@latest
cd my-project
agentid mint-dev --out .agentid          # dev keys + delegation + profile + config
agentid config check --file .agentid/mcp.json
# add read-only mappings for your server's tools (shape: docs/TRY-IT.md
# Level 2), re-run config check, then:
agentid wrap --config .agentid/mcp.json -- <my-mcp-server>
```

`mint-dev`, `config check`, and `doctor` (wiring report MVP) ship today;
`doctor` import/dry-run (existing configs → shadow drafts) is the next DX
build item and is not in the snippet above. TRY-IT Levels 0–4 are the
executed reference path (build binary, downstream servers, env tokens).

**Everyday value for an individual developer (target state; shipped
subset noted per bullet):**

- Coding agents that cannot run destructive commands, force-push, or read
  secrets outside the mandate — the gate brokers local credentials, so
  `.env` files never reach routed tools. *Shipped on routed MCP paths;
  target for shell/hook surfaces (unmapped hook tools allow by default; strict opt-in denies).*
- Deploy/merge actions above a threshold pause for the developer's own
  bound approval instead of executing from a vague prompt. *Target:
  approval mechanics ship in library/demos; file-configured CLI surfaces
  do not install an approval workflow today, and the mint-dev delegation
  carries no budget predicates.*
- Spend caps for subscription/research agents (hard stops, not
  reminders). *Target — minted delegation has no caps today.*
- A receipt history of everything the *gated* agent did overnight —
  diff-like, inspectable, replayable against a changed mandate (§4.13
  simulation). *Shipped in-process (demo/quickstart ledger); durable
  spool/sink persistence is target (§4.7).*
- Incident-replay packs to debug *their own* agent: re-run last night's
  denial against today's mandate in one command. *Target (§4.7).*

**Auth0/Supabase lessons, applied concretely:**

| Lesson (source) | Agentid mechanism |
|---|---|
| Accountless activation, claim later (Clerk R26) | Local-first binary; accounts only for team sync/control plane |
| Framework-native quickstarts (Clerk/LiteLLM R25–26) | By-harness copy-paste setups (page adapters, TRY-IT levels) |
| Doctor + dry-run before enforce (Clerk R26) | `config check` today; `doctor` import/dry-run next |
| One-command local distribution (Ollama R22) | Single Go binary; signed releases; `mint-dev` starter set |
| Mandate/policy packs as versioned blocks (Continue R20) | Signed template library in Git first (marketplace only after review exists) |
| Coding-agent self-install (Clerk 2026, R26) | Published Claude Code skill/MCP proposing wiring under user approval; never auto-enforces |
| Free core, paid organizational scale (PostHog/Supabase R28) | Local enforcement/verification free forever; paid = distribution, approvals, retention, SSO/SCIM, support |
| Own your data (Better Auth R27) | Your keys, your receipts, your policy repo — evidence stays customer-owned |

### 4.16 Cost model

Customer-borne infrastructure at §1.3 measured volumes (dual-signed
≈6.1–6.4 KB/receipt; primary-only ≈1.6–1.9 KB): object storage ≈61–64 MB/day
at 10k/day dual-signed, ≈610–640 MB/day at 100k/day before
compression/lifecycle tiering — storage is a solved, cheap shape; the
index (metadata only) is smaller. Compute: decision-path CPU is dominated
by signature operations (ES256 verify/sign cheap; ML-DSA-65 the expensive
leg, §4.1) — at ~12 decisions/s burst (§5) the §4.1 measured local deny path
leaves compute headroom on one modest node; that is an inference from a
sequential single-client baseline, not a load proof (fleet-QPS proof is
§8 step-5 exit evidence, owner: evidence-plane). Cost pressure arrives
only with fleet-scale QPS, where async PQ (§4.1)
caps the hot path. Human cost dominates: approval paging is the scarce
resource, budgeted in §4.5. No per-decision vendor metering exists in
this design (memo §4.6).

## 5. Scaling path

1. **Single-node (today):** gate + in-process ledger + local files
   (delegations/profile/config loaded at startup). `SQLiteLedger` is an
   unwired partial library slice and spool/sink is target (§4.7/§9).
   Correct for one team/one harness.
2. **HA gate fleet:** stateless gate replicas behind the harness/gateway;
   shared durable stores (ledger index, used-key store, spool/object
   storage). Decision path is CPU-bound signature work — replicate
   horizontally; chain appends serialize per fleet via the store's
   append primitive.
3. **Multi-region: deferred.** Linear hash chains do not merge by
   sequence number — two regions appending the same seq fork `prev_hash`
   with no defined fork choice, which would break the single offline-proof
   story (§3 step 5). Candidate shape (per-region chains + cross-anchors
   over region heads, fork-aware bundle verify) is an open question (Appendix)
   until specified; mandate *bundles* already replicate trivially via
   Git/object storage, so only the evidence chain is the hard part.

Scale triggers, reconciled with §1.3: at 100k actions/day the average
is ~1.2 decisions/s (~12/s at a 10× burst) — a single node suffices on
throughput; step 2 (HA) is justified by availability, not QPS.

Bottleneck ranking: (1) ML-DSA-65 sign/verify cost at high QPS → batch/
async PQ (§4.1); (2) receipt write amplification → spool+batch flush;
(3) status-list freshness vs availability → TTL policy (§4.9);
(4) index growth → partitioning by fleet/time (boring, solved shape);
(5) per-fleet append serialization — binds only beyond the §5 burst
volumes; sharding by fleet id keeps it boring.

## 6. Security mapping (threat → design answer)

- **Prompt injection / confused agent** → authority lives in signed
  mandate + gate-held credentials; injected instructions cannot widen
  scope (attenuation-only chains).
- **Replayed approval** → envelope-digest binding + expiry + used-key.
- **Schema/tool drift** → digest-checked schemas; drift blocks + receipts.
- **Approver fraud / rubber-stamp** → role-scoped approvers, dual control
  above mandate thresholds, paging-rate metrics, full-context requests.
- **Supply-chain packs** → signed bundles, provenance, pinned digests;
  unsigned or digest-mismatched bundles are rejected.
- **Gate compromise** → blast radius = live leases (minutes); keys in
  KMS/HSM (target), rotation via kid pinning; receipts remain verifiable
  offline against published keys.
- **Unwrapped / unmapped path** → today unmapped hook tools allow with no
  receipt (stated gap, §9); target is mapped-or-denied. No claim in this
  design covers a path that never reaches the gate.

### 6.1 Privacy

Receipts carry refs and digests, never secrets or raw payloads (§1.2);
subject references are pseudonymous by default. Data-subject rights
(access/erasure) execute customer-side via the erasure planner slice
(tombstone + re-anchor, §4.7) — the gate never deletes chain links.
Purpose binding is a mandate field (§4.13 `data_classifications`);
column-level binding is target and stated as such in §10.

### 6.2 Compliance mapping

Evidence maps to SOC 2 CC7.2/CC8.1 — design targets, readiness evidence only (monitoring/logging; change-management
traceability) and EU AI Act Art. 12 logging as **design targets —
readiness evidence only**. Receipts support audit sampling; they do not
constitute compliance, and no auditor acceptance is claimed. Any future
compliance claim requires its own audited implementation record.

## 7. Alternatives considered

Simplicity constraint priced into every entry below: new components must
reuse the one decision core; spool/sink and the lease broker are the only
new stateful pieces this design approves — anything else needs a
superseding ADR (§11).

- **Harness hooks only** — rejected: same trust domain as the agent,
  string matching, no portable evidence (R7). Kept as one entry point.
- **Hosted SaaS gate** — rejected as default: breaks customer-owned
  keys/evidence and offline verification; viable only as optional
  control plane over the same local gate.
- **Per-tool proxies everywhere** — rejected: wiring explosion (R15);
  central broker + discovered tools replaces it.
- **LLM-as-judge gating** — rejected: non-deterministic, unbound to
  mandate, no receipt-grade evidence. Deterministic predicates only.
- **Synchronous dual-signing everywhere** — rejected as the *only* mode:
  PQ cost in the hot path at fleet QPS (§4.1/D3). Kept as today's shipped
  library/demo behavior; async PQ is the shipped shape.
- **Fail-open on policy-unavailable** — rejected (D2): silent ungated
  execution defeats the product; availability is bought with bundles/TTL,
  not permissiveness (§4.9).
- **Merge-by-sequence multi-region chains** — rejected (D4): forked
  `prev_hash` with no fork choice breaks single-chain offline proof.
- **Drop-oldest receipts under spool pressure** — rejected (D5): silent
  evidence loss contradicts §1.2 durability; fail-closed sheds load
  explicitly instead.

## 8. Rollout (mapped to Stage-1 roadmap)

1. Mandate pack + compiler MVP (today's 3 files → 1 signed bundle),
   shadow simulation.
2. Doctor/import for one harness; tool discovery + classification v1.
3. Broker leases for one credential type (HTTP bearer) end-to-end.
4. Durable approvals in one existing channel (Slack or ticket) with
   envelope binding + expiry (partial today).
5. Evidence sinks (object storage + index) and scheduled anchoring.
6. Autonomy promotion workflow + paging-rate guardrails.
7. Revocation production wiring end-to-end (status distribution + instant
   lease kill; roadmap build #5).
8. Paid control plane — team policy distribution, centralized approvals,
   retention/sinks, SSO/SCIM (roadmap build #8). Economics boundary per
   memo §4.6: local core free forever; never surprise-meter a safety
   decision; publish limits before enterprise rollout.

Ship ≠ release: merging code (ship) does not promote shadow→enforce
(release); the step-2 gate below is the release decision, and API-surface
changes (§2 catalog) pass surface review before exposure. Phase exit
criteria (design targets). Owners/dates: TBD-with-owner — the program
owner assigns named owners and dates at kickoff *before step 2 starts*
(Appendix open questions); baselines are measured in the shadow window and
recorded before any enforce gate can pass. No date is claimed in this doc:

| Phase gate | Criterion (baseline → target) |
|---|---|
| Step 2 shadow → enforce | Critical-effect false-denials = 0 in canary window; would-deny diff reviewed (§4.13) |
| Step 4 approvals live | Median approval latency <1h in pilot; paging rate within mandate fatigue budget (§4.5) |
| Step 5 sinks live | Spool lag p95 < flush interval target (≤60s); anchor staleness < batch cadence ×2 |
| Availability (step 2+) | Decision path ≥99.9%/month per replica set — numerator: successful decisions + healthchecks over total gate-minutes; owner: operator. Exhausting the 0.1% monthly error budget pauses shadow→enforce promotions until a recovery window passes (target policy) |

Steady-state failure drills (target, before step 4): game-days inject the
§4.9 failures (policy-unavailable, sink-down, spool-full, approval-down,
signer-down) against the hypothesis that the matrix outcome occurs;
evidence owner TBD (operator). A matrix row with no drill evidence remains
a stated semantic, not a verified one.

Kill/pivot criteria: pre-committed in `docs/ADOPTION-PLAN.md` §7A
(activation, value, friction, latency, revocation, retention, commercial
thresholds — cited by section, not paraphrased); adoption-kill threats
from memo §4.9 (optional gate, incumbent absorption) are tracked there.
This design does not override them.

## 9. Today vs target (honesty split)

| Component | Today (in Go core) | Target (this design) |
|---|---|---|
| Decision gate | Routed MCP paths fail closed incl. unknown-tool rejection; typed predicates, drift checks. Hook surfaces: **mapped-or-deny by default** (shipped: `allow_unmapped` legacy opt-in only; strict deny incl. shadow, integration-tested). MCP unknown-tool / invalid-arguments / policy-unavailable denials receipted (signed denial receipts, sink-visible); receipt-*mint* failures inside Act remain unreceipted by necessity | Receipted denials incl. policy-unavailable (target); same core, all discovered tools centrally |
| Mandate authoring | `agentid compile` (JSON or YAML-subset mandate + tools registry → loadable bundle, format-independent deterministic digest, scoped predicates) shipped; signed mandate versions target | One signed mandate pack compiled to bundle |
| Credentials | Wrapper-held static secrets on routed paths; opt-in lease broker (`"broker": true`) issues per-call scoped leases resolved via the provider ladder (env/file/command/chain/Vault KVv2/AWS Secrets Manager/GCP Secret Manager shipped; native cloud KMS target) | JIT scoped leases from vault references |
| Approvals | Bound workflow slices + durable file-backed workflow (`approval_dir`) + authenticated HTTP review endpoints on `mcp-serve` (`/v1/approvals`, reviewer signer via `approval_reviewer_key`; generic webhook receiver + Slack paging/interactive buttons shipped (signed callbacks); HMAC-signed ticket callbacks and OIDC operator identity (RS256/ES256 JWKS, subject recorded) shipped; ticket/IdP-native transports target) | Channel approvals bound to envelope, expiring |
| Revocation | Expiry structural; status-list partial + opt-in `status_file` live refresh (mtime-gated; malformed keeps last-good; tested). Mandate/profile changes still need restart/reload — no combined today bound is claimed (§1.2) | Bounded-staleness propagation within the §1.2 target bound + instant lease kill |
| Receipts/anchors | Signed chains in in-process ledger, offline bundles; opt-in evidence sink (`evidence_dir` spools receipts fsynced before append, reloadable; `evidence_webhook`/`evidence_object_url`/`evidence_siem_url` (Splunk HEC) deliver after spool — best-effort beside a durable spool, fatal when sole record (`s3://` URLs get stdlib SigV4 signing + optional signed S3 Object Lock/WORM headers when `evidence_object_lock_mode`+`retain_until` are configured — bucket must have Object Lock enabled); `agentid anchor` bucket-stamps sink heads; `agentid evidence provision-bucket --object-lock` provisions WORM buckets); `SQLiteLedger` partial unwired slice. RFC 3161 plumbing: in-process CMS verification (`VerifyTimestampRespCMS`, Sectigo fixture) + `verify-tsa` CLI against pinned roots + bucket stamps; ops runbooks shipped (`docs/ops/`: anchoring loop systemd/cron, OTel collector, TSA pin/rotation) | + managed TSA provision/rotation (operator-run today per `docs/ops`) |
| Discovery | Offline registration + annotation-based effect classification (`doctor --discover`, fail-closed stages), live discovery over stdio (`--command`) and streamable HTTP (`--url`, JSON+SSE, session id, protocol version) handshake-tested, and opt-in wrap-mode startup auto-registration (`auto_register_tools`+`auto_register_system`: explicit config wins, untrusted provenance, fail-closed stages, pruned on list change, race-tested) | Registration across configured servers, effect classification from observed behavior |
| Benchmarks | Local hook-serve suite (`tools/benchgate -suite`): deny / approval-band / allow scenarios, per-scenario nearest-rank p50/p95/max, false-positive count, optional `-concurrency` parallel load; MCP tools/call suite (`-mcp`: allow / side-effect deny / unknown-tool deny); artifacts in `intent-work/bench-suite-2026-12-13/` | Approval-HTTP suite and production-shaped signers |
| PQ signing | Synchronous dual-sign (library/demo paths) plus async pipeline: `pq_async`/`pq_queue_dir` durable queue, in-process drain, `agentid pq drain` signer-down recovery, attestation records bound to the unchanged receipt id; `pending_pq` verdict (`valid_primary_pq_pending`, never plain valid), `AttachPQLeg`, bundle leg report | Fleet-scale async tuning and PQ-cost benchmarks (§4.1/D3); same verdict contract |
| Developer setup | `mint-dev` starter set + TRY-IT Go-only levels (`wrap` canonical first-run path, `hook-serve` curl contract); `doctor` wiring report + Claude-settings import + MCP-client imports (Claude/VS Code JSON, Codex TOML subset) + offline discovery classification; signed template library (`template sign/verify/use`, trusted-key required) shipped MVP (existing config → draft mandate/tools, dry-run) | Full per-harness import/dry-run matrix, hosted template service (fetch from any HTTPS host shipped), claim-later accounts |
| Observability | OTel span projection shipped (DEVELOPMENT status); page demo spans are a static example | Live span emission bound to receipt ids + ops dashboards (§4.12) |
| Keys/rotation | `rotate` CLI + `/v1/keys` shipped; dev signers for local use; KMS custody shipped (`signer_kms_provider=awskms|gcpkms`, stdlib HTTP, public key pinned at load, no private key in process) and external command custody (`signer_command*` for HSM/KMS CLIs); rotation ceremony shipped (successor-signed rotation records + `rotate status` overlap/record report); dual-control rotation shipped (`rotate request`/`approve`, distinct operator and key, single-use, both signatures re-verified) | Native PKCS#11 binding, approver identity inside the signed approval, pinned-CA external anchoring |

## 10. User benefits — exhaustive list by persona

Each benefit names the mechanism that delivers it. Status follows §9.

### Individual developer / indie hacker

- Destructive agent actions stop before they run (§4.5 thresholds; shipped on routed paths).
- Secrets never reach the agent *for routed tools*: credentials brokered at the gate (§4.4; shipped as wrapper-held injection, leases target). Unmapped hook tools today run with the agent's own environment (§9 gap).
- One wiring covers every *mapped* tool the harness exposes (§4.14; shipped mapped-only for MCP with unknown-tool rejection, unmapped hook tools allow today; automatic classification is target).
- Overnight agent activity becomes inspectable receipts instead of terminal scrollback (§4.7; shipped).
- Mandate changes are simulated against recent receipts before enforcing (§4.13; shipped as `receipts simulate`, exact-envelope reconstruction only).
- Local-first: no account, no card, no server required for first value (§4.15; shipped via mint-dev/TRY-IT).

### Platform / security owner

- One signed mandate per agent, centrally enforced across harnesses (§4.13/§4.14; target compile, shipped decision core).
- Blast radius bounded by expiry + attenuation + lease TTLs (§4.4/§4.10; shipped expiry/attenuation, leases target).
- Approvals bound to envelope digests with expiry — stale or replayed approvals reject (§4.5/§4.6; shipped mechanics, channel integrations target).
- Shadow-first rollout with would-deny diffs before enforcement (§4.2; would-deny diff shipped via `receipts simulate`, shadow mode shipped; combined rollout workflow remains target).
- Revocation with a stated combined staleness bound (§1.2; shipped expiry, producer wiring target).
- Break-glass exists but is dual-controlled and post-hoc reviewed (§4.5; target).

### Auditor / compliance

- Offline-verifiable signed receipts (body digest, dual signatures) with zero vendor calls (§4.7; shipped).
- Anchored chain heads make later tampering evident to third-party verifiers once external anchoring is configured (§4.8; shipped bucket flavor is operator-signed — operator trust is reduced only under the external-TSA target).
- Mandate version history is itself signed and hash-chained (§4.13; target).
- Request→approval→decision→result trace per consequential action supports change-evidence sampling as a design target (SOC 2 CC7.2/CC8.1 mapping; readiness evidence only).
- Denials *on gated paths* are receipted too — "what did the agent almost do" is auditable there (§4.7; shipped), including unknown-tool and policy-unavailable MCP denials. Unmapped hook tools allowed under the legacy opt-in still carry no receipt (§9).

### Agent builder / framework author

- One HTTP contract (`POST /v1/pre-tool`) usable from any stack (§4.14; shipped).
- Fail-closed defaults: malformed/unavailable policy denies consequential work (§4.9; shipped on routed paths).
- Tool registration + effect classification as signed data, not code (§4.3; target registration protocol, shipped manual mapping).
- Subagent delegation with mechanical attenuation and blame (§4.10; shipped chain verification).

### Delegating principal (manager / end user)

- Agents act freely inside explicit bounds; humans are paged only at thresholds (§4.5 fatigue budget; shipped mechanics).
- Every action attributable to a named mandate version and approver (§2 entities; shipped receipts).
- Authority narrows by mandate change within the §1.2 combined bound (bundle TTL + status age + skew; today the wrapper also loads config at startup — restart/reload required); widening needs dual signatures (§4.13; target).
- Bigger agent jobs become sign-off-able: agents leave isolation under scoped authority instead of broad tokens (§4.4/§4.11; target leases/promotion).

### Data subject / affected end user (the customer the agent acts on)

- Disputes settle by one receipt lookup: what was authorized, by whom,
  under which mandate version — no agent transcript archaeology (§4.7;
  shipped receipts on gated paths).
- Minimum-necessary access to their data per call: data classifications
  + purpose scope in the mandate (§4.13 fields; target binding —
  shipped: receipts carry refs/digests, never raw payloads, §1.2).

### Approver / on-call responder

- Requests arrive with full context in the existing channel; paging only
  at thresholds (§4.5; mechanics shipped, channel integrations target).
- Overnight containment inside pre-approved playbook classes executes
  without waking anyone; expansions page with receipts attached
  (§4.5/§4.9; target).

### Service owner

- Defines actions and policy for their service inside mandate sections
  they own (§4.13; target authorship split, shipped delegation chains).

### Incident responder

- Machine-speed containment inside pre-approved classes stays
  attributable per hop (§4.10; shipped chain verification, target
  playbook classes); post-incident, the receipt chain answers
  "who authorized what" without interviewing the agent.

Note: the receipt benefit legitimately recurs across personas above (it
is one mechanism serving four audiences); each bullet names its own
use, not a distinct mechanism.

## 11. Decision records (ADR index)

Load-bearing choices, ADR-style. Each entry: decision, alternatives
rejected, consequences, reevaluation trigger. (Full ADR files are cut
from these entries on approval, per `doc/adr` convention.)

- **D1 Central enforcement at the agent boundary.** Alternative: per-tool
  proxies. Rejected: wiring explosion (R15) and tools churn faster than
  policies. Consequence: plug surfaces (§4.14) share one decision core.
  Reevaluate if a harness proves incapable of hosting/pointing at a gate.
  Confidence: medium (no production fleet data yet). Reversibility: two-way
  door (surfaces are additive over one core).
- **D2 Fail-closed semantics.** Alternative: fail-open with alerting on
  policy-unavailable. Rejected: silent ungated execution defeats the
  product. Consequence: availability work goes into bundles/TTL/cache,
  never into permissive fallbacks (§4.9). Confidence: high (product
  invariant, memo §1).   Reversibility: one-way door — reversing it after
  customers rely on the promise costs trust, not just code; change only
  by superseding ADR with pilot availability data.
- **D3 Primary-sync / PQ-async signing.** Alternative: fully synchronous
  dual-sign. Rejected: PQ cost in the hot path at scale (§4.1).
  Consequence: `pending_pq` verdict state exists (shipped: receipt verdict + late attach + bundle leg report + durable async queue/drain, §9)
  and bundle verify must never present it as plain valid. Reevaluate when
  fleet QPS data lands. Confidence: medium. Reversibility: two-way door
  (signing pipeline is internal; verdict migration is the costly part).
- **D4 No multi-region chain merge (yet).** Alternative: merge-by-sequence.
  Rejected: forked `prev_hash` with no fork choice breaks offline proof.
  Consequence: per-region chains + cross-anchors is an open question.
  Reevaluate when a second region is commissioned. Confidence: medium-high
  **Founder decision 2026-12-13: deferral confirmed.** No second region is
  commissioned; single-region chains stand and the per-region +
  cross-anchor-of-anchors question stays open until commissioning.
  (fork argument is structural). Reversibility: one-way door once a second
  region ships — chain format choices cannot be retro-merged.
- **D5 Spool-full fails closed.** Alternative: drop oldest receipts under
  pressure. Rejected: silent evidence loss contradicts durability (§1.2).
  Consequence: consequential actions deny at the bound; capacity alerts
  are paging-grade. Confidence: medium-high. Reversibility: two-way door
  (bound/TTL policy tunable per deployment).
- **D6 Bundle digest excludes signatures/timestamps.** Alternative: sign
  everything including `issued_at`. Rejected: breaks deterministic
  compile (§4.13). Consequence: mandate-bundle digest definition
  deliberately diverges from `Receipt.Body` (which includes `issued_at`)
  and from shipped `PolicyBundle` (§4.13). Confidence: high.
  Reversibility: one-way door (digest definition is persisted in signed
  bundles; changing it forks verification). Reevaluate on first production
  incident contradicting the rationale.
- **D7 Widening classifier + override floor.** Alternative: review-time
  judgment per change. Rejected: unreviewable at fleet scale and a silent
  widening hole (§4.3/§4.13). Consequence: semantic-diff classifier,
  compile errors for self-approval/missing expiry, dual control below
  the consequential floor. Confidence: medium. Reevaluate after first
  year of mandate-change operations data. Reversibility: two-way door
  (classifier rules tunable; signed history stays valid).
- **D8 Deterministic compile.** Alternative: operator-assembled artifacts.
  Rejected: today's 3-file drift (R17). Consequence: golden-vector tests,
  digest invariant (§4.13). Confidence: high. Reversibility: two-way
  door (compiler internals; digest invariant is the contract).
- **D9 At-least-once + downstream idempotency.** Alternative exactly-once framing was **not adopted**:
  not achievable cross-system (DDIA); claiming it would be false.
  Consequence: `unknown` outcome state (target, §4.6);
  receipt-derived idempotency-key forwarding is target — none is sent
  today (§4.6). Confidence: high. Reversibility: one-way door (the
  honesty boundary is a customer-facing semantic; relaxing claims later
  is easy, tightening after overclaiming is not).
- **D10 Spool-then-sink receipt pipeline.** Alternative: synchronous sink
  writes in the decision path. Rejected: sink latency enters gate p95.
  Consequence: ack point = fsynced spool append (§1.2 target); spool-full
  fails closed (D5). Confidence: medium-high. Reversibility: two-way door.
- **D11 Periodic (batched) anchoring.** Alternative: per-action TSA calls.
  Rejected: cost/latency/availability coupling (§4.8). Consequence:
  staleness is a reported metric, not a decision dependency. Confidence: high.
  Reversibility: two-way door (cadence is policy).
- **D12 Gateway-default placement.** Alternative: in-process-only SDKs.
  Rejected: weakest boundary (agent-hosted enforcement). Consequence:
  §4.14 surfaces share one decision core; in-process is a target surface,
  not the default. Confidence: medium. Reevaluate if gateway latency
  measurably breaks the §1.2 budget at fleet scale. Reversibility: two-way
  door (placement default, not wire format).

Status/confidence note: D1–D6 as written at draft time; D7–D12 added in
the same pass. All entries proposed until cut to numbered ADR files on
approval (see §11 header note).

### Vision trace (memo §4 → this design)

| Memo element | Where it lands here |
|---|---|
| §4.1 non-user persona | §1.1 non-goals paragraph |
| §4.2 loop (define→compile→broker→act→stop→prove) | §3 walkthrough steps 1–5 + §4.13–§4.15 |
| §4.3 three planes | §3 diagram (control / gate / evidence) + §4.14 surfaces |
| §4.5 non-goals | §1.1 explicit non-goals paragraph |
| §4.4 trust ladder | §4.11 (promotions) + §10 (benefits per rung) |
| §4.6 economics boundary | §1.2 cost row + §8 step 8 |
| §4.7 product metrics | §4.12 (product metrics paragraph) |
| §4.8 evidence anchors | §1.3 (Battery n=100 CXOs 33%/+48%; Jellyfish ~20M PRs <0.2%; vendor surveys directional-only) + §1.2 compliance row |
| §4.9 pre-mortem specifics | §8 kill paragraph (optional gate, incumbent absorption) + below |
| R6 scenarios (12) | §10 personas + §4.11 ladder claims; full scenario catalog lives in memo/transcript, not duplicated here |
| R13 taxonomy (15 categories) | Compressed to effect classes + plug surfaces (§4.3/§4.14); enumeration stays in the memo |
| R2 incident definitions | §0 (Replit Jul 2025; Air Canada 2024, publicly reported) |

Pre-mortem specifics carried forward: incumbent harnesses absorbing
hook+receipt basics pushes differentiation to credential-boundary +
cross-harness mandate + offline portability (§7); identity platforms
moving up-stack (Clerk-class) is answered by staying deterministic and
narrow (§4.5 non-goals); if agents stay <1% of consequential actions the
wedge fails — ADOPTION-PLAN §7A kill criteria decide.

## Appendix — sources and method

- `intent-work/agentid-page-revamp/DESIGN-PRACTICES.md` — the 13 invariants
  this rewrite follows, distilled from the sources below. Where this doc
  and the invariants conflict, the invariants win and the doc is wrong.
- Hello Interview, "System Design Requirements Gathering" (Stefan Mai,
  hellointerview.com/blog/system-design-requirements) — requirements
  prioritization, quantified NFRs, estimation only when design-relevant.
- Hello Interview delivery framework (requirements → entities/API →
  high-level design endpoint-by-endpoint → deep dives hardening against
  NFRs/bottlenecks), incl. the WhatsApp breakdown's scale-out deep dive.
- Alex Xu, *System Design Interview* — same skeleton (requirements,
  estimation, API, data model, high-level, deep dive); used as cross-check.
- DDIA (Kleppmann) — idempotency and at-least-once honesty (§4.6);
  no exactly-once claims anywhere in this design.
- Vision: `intent-work/agentid-page-revamp/PRODUCT-MEMO.md`;
  adoption gates/kill criteria: `docs/ADOPTION-PLAN.md`;
  shipped-slice split: `docs/architecture/overview.md`.

### Open questions (deliberately undecided)

- Lease granularity: per-call vs per-session tokens where downstreams
  support scoped API keys (API-dependent; default per-call). Owner:
  broker; needed before §8 step 3.
- Status distribution: push (webhook) vs pull (poll) per deployment —
  both bounded by the same max-age contract. Owner: control-plane;
  needed before §8 step 7.
- PQ async rollout threshold: fleet QPS / PQ-cost level at which D3
  activates (evidence: benchgate PQ-leg timing at fleet scale; owner:
  evidence-plane; needed before §8 step 5).
- Multi-region evidence chains: per-region chains + cross-anchor-of-anchors
  with fork-aware bundle verification (§5 step 3 deferred until specified).
  Owner: architecture; needed before any second-region commissioning.
- §8 phase owners and dates: named owners + dated phase plan for every
  exit gate. Owner: program owner; needed at kickoff, before step 2 starts.
- Allow-path (downstream-included) latency budget: quantified budget +
  harness. Owner: evidence-plane; needed before §8 step 5.
- Autonomy-promotion numeric bars per rung (§4.11). Owner: control-plane;
  needed before §8 step 6.
- Unsigned-decision queue for signer-down periods (§4.9 KMS/HSM row):
  spool format + recovery signing semantics. Owner: evidence-plane;
  needed before any production-fleet rollout.

**Deliberately not applied, with rationale.** Experimentation-platform
mechanics (assignment/exposure assignment machinery) do not apply: this
product has no user-facing experiment surface; shadow trials are
measurement, handled by the exposed-actions denominator rule (§4.12).
Training-scale practices (fleet goodput, checkpoint-vs-replica recovery)
do not apply to a single-binary gate; deterministic compilation and
receipt-anchored replay are the adopted analogues (§4.13). No public
governance/commitment claims are made anywhere in this doc; every
compliance reference is a design target — readiness evidence only (§6.2).
