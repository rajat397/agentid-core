# Agentid — ideal-state system design

**Status:** Target design (ideal final state). What ships today is split out
in §9; every component below is labeled present / partial / target there.
**Method:** Hello Interview delivery framework (Stefan Mai, "System Design
Requirements Gathering" + framework breakdowns): quantified functional and
non-functional requirements first, capacity math only where it changes a
design decision, simple high-level design built endpoint-by-endpoint, then
deep dives that harden against the non-functional requirements. Blended with
the Alex Xu step skeleton and DDIA reliability discipline (idempotency over
exactly-once claims).
**Vision source:** `intent-work/agentid-page-revamp/PRODUCT-MEMO.md` §1–§4.
**Product form assumed:** self-hosted Go core + optional operator control
plane (see `docs/architecture/overview.md` for the shipped-slice split).
§5 mechanisms and §4.10–§4.11 details (dual-control break-glass, fleet
predicates, paging guardrails) are design elaborations by this doc, not
verbatim memo elements; everything else traces to §1–§4 of the memo.

---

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
   see §9. Closing that gap is a stated target, not current behavior.)
3. **Bind approvals to the exact action.** Crossing a threshold pauses with
   full context; approval arrives in the existing channel (Slack, ticket,
   IdP) and binds to the envelope digest — prompts alone never authorize.
4. **Prove offline.** Every verdict emits a signed, hash-chained receipt a
   third party verifies from artifacts, with no vendor call.
5. **Revoke and expire structurally.** Delegations expire by construction;
   revocation propagates within the combined bound in §1.2 (bundle TTL +
   status max-age + clock skew).

Extended: mandate-as-code in Git with shadow simulation of changes; tool
discovery + effect classification (unknown consequential → approval/deny);
doctor/import of existing harness/MCP configs into shadow drafts; multi-hop
attenuation for subagent chains; break-glass with post-hoc review;
scheduled mandate-review reminders (recertification; not certification of the product); evidence sinks (object storage/WORM/SIEM);
autonomy promotion/demotion from receipt history under human sign-off.

Explicit non-goals: identity provider, prompt/content guardrail, LLM judge,
observability suite, hosted CA/TSA. Deterministic checks only. Non-user
today (stated plainly, memo §4.1): a single developer in an interactive
laptop session — harness gates may suffice there.

### 1.2 Non-functional (quantified)

| Quality | Requirement (quantified where it drives design) |
|---|---|
| Latency | Gate decision p95 < 25ms local (deny path measured p95 8.4ms, §4.1); allow path adds downstream time, reported separately, never hidden inside gate latency |
| Availability semantics | Fail closed on policy-unavailable (block + receipt); break-glass is an explicit, expiring, audited exception — never silent fail-open. Design target: decision path 99.9%/month per replica set (target, not measured); mandate plane replicated via Git |
| Consistency (CAP) | Mandate/config plane: CP (signed, versioned, Git-backed; stale config rejected by digest). Decision path: available under partition with bounded staleness — gates pin the highest-version signed bundle at/above the configured digest floor; older bundles reject once the floor advances (no silent divergence). Defaults: bundle TTL 15m, status max-age 60s today (target ≤5m), clock skew ≤30s → combined revocation-visibility bound ≤ ~16.5m today, ≤ ~21m at target defaults (tunable per mandate; design targets, not measurements) |
| Durability | Receipts are the system of record: append-only, spool-then-sink, zero loss tolerated after ack; anchors make later tampering evident |
| Security | Enforcement outside the agent process; credentials brokered, never handed over; approvals bound to envelope digests; packs signed with provenance |
| Privacy | Receipts carry refs/digests, never secrets or raw payloads; subject refs pseudonymous by default |
| Scale targets | 1 org → thousands of agents; 10k–100k consequential actions/day/org (§1.3); decision path stateless and horizontally replicable |
| Compliance | Evidence maps to SOC 2 CC7.2/CC8.1 and EU AI Act Art. 12 logging as design targets, readiness evidence only — receipts support audits, they do not constitute compliance |

### 1.3 Capacity estimation (only where it changes design)

- **Receipt volume drives storage design.** ~2–3 KB/receipt × 10k/day ≈
  tens of MB/day; × 100k/day ≈ tens of GB/year (§4.8 in memo). Consequence:
  receipts go to customer-owned append-only object storage with a metadata
  index; anchoring is periodic (batched head), never per-action.
- **Signature cost drives the deny path.** ES256 verify is cheap; ML-DSA-65
  verify is the expensive leg. Consequence: PQ verification is batched/
  async on the evidence plane; the hot decision path verifies primary
  signatures synchronously and records PQ verification as a receipt-persist
  step with its own latency line (§4.1).
- **Approval queues are human-bound, not compute-bound.** Threshold paging
  volume is capped by mandate budgets; consequence: approval service is
  low-QPS, optimise for correctness (binding, expiry) over throughput.

## 2. Core entities and API surface

Entities (fields that matter to the design; ids/digests everywhere):

- **Mandate** — `id, principal, agent_id, environment, allow{systems,
  effects, caps}, require_approval[], deny[], expires_at, retention,
  version, signature, prev_version_hash` (Git-versioned, signed).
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
  digest, decision, outcome (allowed/denied/not_executed/succeeded/
  failed/unknown/pending_pq), profile digest, signatures[]`. Hash-chained
  per fleet. Signatures are excluded from the body digest, so a late PQ
  signature appends without changing the receipt id (§4.1).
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
- `GET /receipts/verify`, `GET /v1/keys` (exist today)
- [`POST /v1/status/publish`, lease issue/revoke internal to broker]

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
2. **Discover** — harness/gateway registers tools; classifier assigns
   effect classes from schemas + API scopes; unknowns default to
   approval-required (never silently read-class).
3. **Decide** — gate builds the envelope from operator mapping, verifies
   chain signatures + attenuation + expiry + status, evaluates typed
   predicates (caps, windows, budgets), checks drift (schema/manifest
   digest), consumes replay key, then either denies (receipt, no
   downstream), pauses for approval, or brokers a scoped lease and calls
   downstream, appending a result receipt.
4. **Approve** — threshold hits create an ApprovalRequest bound to the
   envelope digest; approval via existing channel returns a signed,
   expiring approval; gate re-verifies digest match before proceeding.
5. **Prove** — receipts spool locally, flush to sinks, index for query;
   anchor stamps batch chain heads periodically; auditors export bundles
   and verify offline (`evidence verify`, `/receipts/verify`).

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

### 4.2 Mandate compiler and GitOps rollout

Mandate YAML (memo §4.2 shape) compiles deterministically to: delegation
chain roots, validation profile, tool classifications, approval routes,
lease policies. Bundle is signed and content-addressed; gate pins bundle
digest. Rollout: PR → shadow simulation (replay recent receipts against
proposed bundle, report would-deny/would-allow diffs) → merge → distribute.
Rollback = previous bundle digest (one config change). This is the piece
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
references. Per call (or short session), broker mints a scoped lease:
system-scoped, action-scoped, TTL minutes, single-purpose token/credential
where the downstream API allows it. Revocation = lease kill + status-list
entry; blast radius bounded by TTL even if revocation propagation lags.
Where downstreams only accept static keys, the gate injects at call time
and the agent still never sees the secret (today's PEP shape).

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

### 4.6 Replay and downstream idempotency (honest boundary)

Gate consumes a durable used-key per consequential action (nonce +
envelope digest, TTL ≥ approval window) so the same approval cannot
execute twice. Downstream execution itself is at-least-once from the
gate's viewpoint: the gate forwards an idempotency key derived from the
receipt id and records outcome (succeeded/failed/not_executed). No
atomic cross-system claim is made anywhere; unknown-outcome is a first
class receipt state for reconciliation, not a silent retry.

### 4.7 Receipt pipeline and evidence sinks

Write path: append to local chain → spool → flush to (a) object storage
(WORM-capable bucket), (b) metadata index (Postgres/SQLite-class),
(c) optional SIEM/stream sink. Backpressure: spool bound with alerting;
gate continues deciding (receipts spool durably on local disk — decision
availability never waits on sink latency beyond spool-append). Retention and legal hold are per-mandate policy executed by the sink
lifecycle (owner: customer platform team — object-lock plus a signed hold
manifest; erasure = tombstone receipt + re-anchor of the successor head,
never deleting a chain link; the shipped erasure-planner slice plans
exactly this). Shareable incident-replay packs (memo §4.2/R24) export from
this plane: sanitized receipt chain + mandate bundle + reproduction
script, secret-free and safety-reviewed before sharing.

### 4.8 Anchoring

Batch cadence (e.g. hourly/daily per fleet policy): anchor chain head.
Today: RFC 3161 request/response plumbing with a local/mock TSA and the
customer bucket-signer flavor ship; CMS verification against a real
external TSA is an external `openssl ts -verify` operation and is **not**
claimed in-process. Target: pinned-CA external TSA verification.
Anchor outage delays stamps, never decisions; staleness is a reported
metric. Anchoring proves existence/integrity over time; it is not a
per-action timestamp service.

### 4.9 Failure matrix (chosen semantics, stated plainly)

| Failure | Behavior |
|---|---|
| Policy bundle unavailable / unparseable | Fail closed: deny + receipt (shadow still blocks strict consequential) |
| Stale signed bundle within TTL | Decide on last-good bundle; staleness metric + alert; past TTL → fail closed |
| Status list stale beyond max-age | Fail closed for write/spend effects; reads may proceed per mandate policy |
| Approval service down | Threshold actions deny (no approval, no execution); routine in-mandate work unaffected |
| Sink down | Spool locally, alert at bound; decisions continue |
| Spool full (bound reached) | Fail closed for consequential actions: deny with local log entry (no silent receipt loss — no spool slot, no execution). Reads may continue per mandate policy |
| KMS/HSM down | No downstream execution until the primary signature is persisted (pending-PQ may lag, pending-primary may not); denials receipted locally |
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
Promotion never happens from prompt text or self-reported confidence.

### 4.12 Observability

Metrics: decision latency histograms (by outcome), deny-reason counts,
approval latency + paging rate, spool depth/sink lag, anchor staleness,
classification drift events. Traces: OTel spans per action bound to
receipt ids (exists today as static demo; live emission is target).
Dashboards answer: "what did agents almost do this week, and what did
humans approve?" Product metrics (separate from ops metrics, memo §4.7):
time-to-first-denied-receipt, time-to-first-guarded-prod-path, auditor
verify time.

## 5. Scaling path

1. **Single-node (today):** gate + SQLite-class ledger + local spool.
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
   over region heads, fork-aware bundle verify) is an open question (§10)
   until specified; mandate *bundles* already replicate trivially via
   Git/object storage, so only the evidence chain is the hard part.

Scale triggers, reconciled with §1.3: at 100k actions/day the average
is ~1.2 decisions/s (~12/s at a 10× burst) — a single node suffices on
throughput; step 2 (HA) is justified by availability, not QPS.

Bottleneck ranking: (0) per-fleet append serialization — binds only beyond
the burst volumes above; sharding by fleet id keeps it boring; (1) ML-DSA-65 sign/verify cost at high QPS → batch/
async PQ (§4.1); (2) receipt write amplification → spool+batch flush;
(3) status-list freshness vs availability → TTL policy (§4.9);
(4) index growth → partitioning by fleet/time (boring, solved shape).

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

## 7. Alternatives considered

- **Harness hooks only** — rejected: same trust domain as the agent,
  string matching, no portable evidence (R7). Kept as one entry point.
- **Hosted SaaS gate** — rejected as default: breaks customer-owned
  keys/evidence and offline verification; viable only as optional
  control plane over the same local gate.
- **Per-tool proxies everywhere** — rejected: wiring explosion (R15);
  central broker + discovered tools replaces it.
- **LLM-as-judge gating** — rejected: non-deterministic, unbound to
  mandate, no receipt-grade evidence. Deterministic predicates only.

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

Kill/pivot criteria: pre-committed in `docs/ADOPTION-PLAN.md` §7A
(activation, value, friction, latency, revocation, retention, commercial
thresholds — cited by section, not paraphrased); adoption-kill threats
from memo §4.9 (optional gate, incumbent absorption) are tracked there.
This design does not override them.

## 9. Today vs target (honesty split)

| Component | Today (in Go core) | Target (this design) |
|---|---|---|
| Decision gate | Routed MCP paths fail closed incl. unknown-tool rejection; typed predicates, drift checks. Hook-serve: mapped tools fail-closed, **unmapped hook tools currently allow** (no receipt) | Mapped-or-denied on every surface incl. hooks; same core, all discovered tools centrally |
| Mandate authoring | Delegation + profile + mappings (3 files) | One signed mandate pack compiled to bundle |
| Credentials | Wrapper-held static secrets on routed paths | JIT scoped leases from vault references |
| Approvals | Bound workflow slices (partial) | Channel approvals bound to envelope, expiring |
| Revocation | Expiry structural; status-list partial | Bounded-staleness propagation + instant lease kill |
| Receipts/anchors | Signed chains, offline bundles; RFC 3161 plumbing (local/mock TSA — external verification not claimed) + bucket stamps | + spool/sink pipeline, scheduled anchoring with pinned-CA external TSA verification |
| Discovery | Manual tool mapping | Automatic registration + effect classification |
| Benchmarks | One local deny-path line (`tools/benchgate`) | Harness-wide latency/false-positive suites |
| Observability | OTel span projection shipped (DEVELOPMENT status); page demo spans are a static example | Live span emission bound to receipt ids + ops dashboards (§4.12) |
| Keys/rotation | `rotate` CLI + `/v1/keys` shipped; dev signers for local use | KMS/HSM custody (target), rotation ceremony, pinned-CA external anchoring |

## Appendix — sources and method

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
  support scoped API keys (API-dependent; default per-call).
- Status distribution: push (webhook) vs pull (poll) per deployment —
  both bounded by the same max-age contract.
- PQ signing placement: synchronous vs async when measured PQ cost
  exceeds the §4.1 budget at fleet scale (measure first, decide from data).
- Multi-region evidence chains: per-region chains + cross-anchor-of-anchors
  with fork-aware bundle verification (§5 step 3 deferred until specified).
