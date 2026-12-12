# Agentid — ideal final-state product memo

*Written from a full mining of the founder-Q&A transcript (Rounds 0–33, 35 user
turns). Every redirection the founder made is treated as a question a top-1%
builder or investor would ask in the first five minutes. The page must answer
them in reading order, before they are asked.*

---

## 1. The one-sentence product (final state)

Agentid is the authority broker between a human's intent and an agent's hands:
you define one signed mandate per agent, the agent receives only scoped,
expiring, revocable authority inside it, real credentials never reach the
agent, consequential actions outside the mandate stop before they execute,
and every verdict leaves evidence your auditor can verify offline without us.

Supporting line (kept from Round 30): *Stop the agent action you never
approved. Prove everything you did.*

## 2. What the transcript actually says — every redirection, decoded

| Round | You asked / redirected | The elite mind underneath | Page must answer |
|---|---|---|---|
| R1 | one line | Can you say it without jargon? | Hero = one plain sentence |
| R2 | define consequential + agent, with citations | Vague nouns kill deals | Definitions box with real incidents (Replit DB wipe, Air Canada) |
| R0 | mode set: answer as owner, concise | Voice discipline | Founder voice, short answers; transcript saved continuously |
| R3 | human can't know the future — what does "authorized" mean? | Pre-authorization vs prophecy | Three-layer answer: mandate upfront, bound approval at thresholds, receipts always |
| R4 | is the transcript being saved? | Process honesty | Admitted lapse, backfilled, append-every-round rule |
| R5 | approver fatigue; harnesses already gate | Why won't humans rubber-stamp? Why not the incumbent? | Budgets auto-approve routine; humans paged at thresholds; proof justifies higher auto limits |
| R6 | ≥10 concrete scenarios | Show me the world, not the feature | Scenario strip (overnight SRE, refund agent, procurement…) |
| R7 | hooks control, CI records — where's the value? | Incumbent substitution test | Hooks run as you, same trust domain, string matching; CI goes silent where agents decide; receipts live inside the vendor |
| R8 | real enterprises: which agents? | Is this real or a toy category? | Named production agents (support, sales, voice, IT, coding) acting unattended on shared credentials |
| R9 | does anyone care? evidence? audit? storage at swarm scale? | Market + compliance + scale math | Honest evidence with denominators; prevention > forensics; CC8.1/CC7.2 mapping; storage/ownership answer |
| R10 | (scout correction) | Don't launder survey numbers | "≈1/3 of surveyed enterprises in prod, 48% planning; fully autonomous still rare" — with sample stated |
| R11–12 | Auth0/Clerk/Better Auth invariants; one painful problem | Distribution is the product | Wedge mechanics table: minutes to first value, harness-native, open core, docs-first |
| R13–14 | agent taxonomy + trust ladder | Scope honesty | 15-category taxonomy compressed; sandbox→read-only→…→narrowly autonomous ladder |
| R15–16 | why tool boundary? position at the agent boundary | Architecture smell: per-tool wiring doesn't scale | "Authorize once at the agent's authority boundary; enforce centrally where capabilities are exercised" |
| R17–18 | mandate today vs ideal | Show me the artifact | Today's 3-file reality vs ideal one signed YAML mandate (shown) |
| R19 | adoption before enterprise/VC; study AI-native exemplars one at a time | Distribution is designed, not bought | Study method per exemplar: wedge, activation, loop, surface, free boundary |
| R20 | Continue deep dive | Open architecture + config blocks | Mandate-as-code packs, import existing configs to shadow drafts; stricter than Continue (signed, fail-closed) |
| R21 | Aider deep dive | Trust through reversibility + benchmarks | Diff-like inspectable receipts; published latency/false-positive benchmarks; dogfood receipts |
| R22 | Ollama deep dive | One-command local distribution | Single install/run to first denial; pullable signed mandate packs; local-first |
| R23 | Cursor deep dive | Power-user activation inside existing workflow | Screenshotable denial in <1 min; embed in harnesses, never a new destination |
| R24 | Lovable/Bolt/v0 deep dive | Shareable remixable artifacts are the growth unit | Signed incident-replay packs: copyable, pinned, safety-reviewed, no secrets in shares |
| R25 | LiteLLM deep dive | Drop-in gateway + virtual keys | No-agent-rewrite integration; scoped virtual credentials per agent/team/session |
| R26 | Clerk deep dive | Accountless activation, components, doctor | Claim-later only for team needs; mandate picker, approval surface, receipt viewer, policy doctor |
| R27 | Better Auth deep dive | Ownership + plugins + open-core permanence | Embeddable local core; plugin packs; your keys/your receipts/your policy repo |
| R28 | PostHog/Supabase boundary | Free local core, paid organizational scale | Never surprise-meter safety; paid = distribution, approvals, retention, SSO/SCIM, support |
| R29 | synthesize deep dives into locked positioning | One problem, locked | Wedge locked: irreversible action outside mandate; hero metric = time-to-first-denied-receipt |
| R31 | detailed adoption plan + NanoClaw page system | Page hierarchy is a growth surface | One-liner -> proof -> quantified why -> start -> FAQ; phased plan with kill criteria |
| R30 | deny+prove core is not good enough | Event-driven features lose; primitives win | v2 core: replace ambient standing credentials with scoped delegated authority |
| R32 | put final version on the page | Vision labeled as vision | Ideal state presented, every claim split today/target |

## 3. The four lenses

**Karpathy lens — build the smallest thing that verifiably works, then make it demoable.**
Agents are a new programmatic surface; prompts are software-2.0 wishes, not
controls. The demo *is* the argument: one command, one dangerous call blocked,
one receipt you verify yourself. Taste = restraint: deterministic checks over
LLM judging, stdlib core, no framework sprawl. Page implication: runnable
proof above the fold beats adjectives; every section earns its place by
letting a skeptical engineer reproduce it.

**Jeff Dean lens — systems honesty.**
A gate on every consequential call is a distributed system: it has a latency
budget, a failure mode, and a throughput bill. Design for failures (fail
closed, never fail open silently), measure tail behavior, keep the core
simple enough to reason about. Receipt math from R9: only consequential
actions need full receipts; 10k/day ≈ tens of MB/day, 100k/day ≈ tens of GB/yr
— hence customer-owned append-only stores, indexing, periodic anchoring
instead of per-action anchoring. Page implication: a "scale & failure" honesty
box — what happens when the gate is down, slow, or misconfigured — reads as
engineering maturity to Dean, and as risk to everyone else. We state it plainly:
policy unavailable blocks; shadow still blocks strict consequential failures.

**YC lens — make something people want, for one specific user first.**
The user is not "enterprises." It is the platform/security owner who must sign
off before an agent can spend money or change production, and who loses sleep
when a bot account merges at 3am. Wedge: one consequential path, shadow for
one week, then enforce. Do things that don't scale: wire the first path with
the customer, publish their (sanitized) denial replay. Stars are a lagging
output of users, never the strategy (R19). Page implication: one persona,
one path, one week CTA — not a platform pitch.

**a16z lens — why now, why this wedge, why it expands.**
Why now: MCP standardized tool access (2024), agents reached production
tool-calling at enterprise scale, public failures proved instruction-only
controls insufficient, and audit regimes now expect traceable authorized-change evidence (SOC 2 CC7.2/CC8.1 — design targets, readiness evidence only; EU AI Act Art. 12 logging). Wedge-to-platform:
one harness → gateway → workspace; local free core → paid control plane
(policy distribution, approvals, retention, SSO/SCIM) following the
PostHog/Supabase boundary (R28). Moat is not the signature scheme; it is
mandate packs + integrations in every harness + portable evidence customers
keep. Market claims stay bottom-up and denominator-honest (R10): no invented
TAM on the page, ever.

## 4. The ideal final-state product

### 4.1 User and non-user
User: owns an agent rollout; security must sign off before money moves or
production changes. Non-user (say so): a single developer in an interactive
laptop session — harness gates may be enough for you today (R5 honesty).

### 4.2 The loop (the whole product in 30 seconds)
1. **Define once.** One signed, human-readable mandate in Git: principal,
   agent identity, allowed systems/effects, caps, deny list, approver
   thresholds, expiry, retention (R18 YAML is the canonical shape).
2. **Compile.** The mandate compiles to delegations + policy + tool
   classifications. Tools are discovered per harness/gateway and classified
   by effect (read/write/spend/deploy/delete/export); unknown consequential
   effects default to approval or denial (R15–17).
3. **Broker.** Real credentials stay outside the agent. Agents get
   short-lived, scoped virtual authority per session/action (LiteLLM lesson,
   R25). Possession of a token stops meaning permission.
4. **Act inside the mandate autonomously.** Routine work never interrupts a
   human (R5 fatigue answer). Autonomy promotes only from receipt history.
5. **Stop at thresholds.** Crossing a cap/effect boundary pauses with full
   context; approval arrives in the existing channel (Slack/ticket/IdP) and
   binds to the exact action envelope digest (R3).
6. **Prove.** Signed, hash-chained receipts land in customer-owned storage;
   auditors verify offline. Revoke instantly; recertify on schedule — periodic mandate review (not certification of the product) (R17–18).

Every action is inspectable as a diff-like receipt (actor, mandate,
policy version, approval, envelope digest, decision, result), and the
project publishes reproducible benchmarks — time-to-first-denial, gate
latency, false positives (R21). Denial replays are shareable, remixable
incident packs: copyable, pinned, safety-reviewed, secret-free (R24).

### 4.3 Three planes (final architecture)
- **Mandate plane** — packs in Git, versioned, simulated in shadow, signed
  provenance, doctor/import (R20/26 lessons).
- **Broker/gate plane** — enforcement outside the agent process at gateway/
  broker/harness host; the agent cannot police itself (R16). Central, not
  per-tool (R15).
- **Evidence plane** — receipts, anchors, SIEM/WORM sinks, offline bundles
  (R9). Customer-owned; we are never in the verification path.

### 4.4 Trust ladder (R14)
sandbox → read-only → local writes → external reads → approved consequential
writes → narrowly autonomous production operations. Agentid's job is making
each rung grantable and revocable, so agents *leave isolation* safely (R13) —
the outcome users actually buy: bigger agent jobs, less babysitting.

### 4.5 Non-goals (final state)
Not an identity provider; not a prompt/content guardrail; not an observability
suite; not a hosted CA/TSA. Deterministic deny + offline evidence only (R12).

### 4.6 Economics (final state)
Local enforcement, verification, and first denied receipt: free, no account,
no card, forever (R28). Paid later: team/org policy distribution, centralized
approvals, retention/log sinks, SIEM export, SSO/SCIM/RBAC, support. Never
surprise-meter a safety decision; publish limits before enterprise rollout.

### 4.7 Metrics that matter (final state)
Activation: time-to-first-denied-receipt. Wedge: time-to-first-guarded-prod-path.
Safety: % consequential actions inside mandate; approval latency; auditor
verify time. Kill criteria pre-committed in ADOPTION-PLAN.md (R31–32).

### 4.8 Evidence anchors (with denominators, R10 discipline)
- Battery (100 enterprise CXOs): 33% agentic AI in production, +48% planning
  within 12 months. Enterprise sample — not all startups, not spend authority.
- Jellyfish (~20M merged PRs, ~1,000 companies): autonomous agents <0.2% of
  merged PRs. Fully autonomous production action is still rare.
- Monte Carlo 2026 / CSA Jan 2026: vendor-commissioned, directional only.
- SOC 2 CC8.1/CC7.2 + EU AI Act Art. 12 (design targets; readiness evidence only) expect traceable authorized-change
  evidence; none names "signed agent receipts." Receipts map to evidence;
  they do not constitute compliance.

### 4.9 Pre-mortem (what kills this)
Gate is optional (unlike login, R12) → adoption must be earned by the wedge.
Incumbent harnesses absorb hook+receipt basics → differentiation must stay at
the credential boundary + cross-harness mandate + offline portability.
Clerk-class identity platforms move up-stack → stay deterministic and narrow.
If agents stay <1% of consequential actions, this is a feature, not a company
— kill criteria in the adoption plan decide.

## 5. Today vs ideal (page honesty split)

| Promise | Today (proven) | Ideal (target, labeled) |
|---|---|---|
| Scoped authority | Signed delegation + profile + mappings on routed MCP paths | One signed mandate pack compiles to all three |
| Credential brokering | Wrapper-held credentials on routed paths | JIT scoped virtual credentials, agents hold none |
| Deny out-of-mandate | Enforce mode blocks pre-downstream; strict also in shadow | Same, across every discovered tool automatically |
| Approvals | Bound approval workflow slices (partial) | Approvals in Slack/ticket/IdP, bound to envelope |
| Revocation | Expiry structural; status-list partial | Instant revoke + recertification on schedule (periodic mandate review; not certification of the product) |
| Evidence | Signed receipts, offline bundle verify | + SIEM/WORM sinks, periodic external anchoring |

## 6. Page conversion spec (implemented from this memo — checklist below)

Implemented: hero loop sub; loop section first after hero; definitions
strip; trust-ladder line; 10 scenarios; named production agents;
hooks+CI FAQ; denominators in FAQ; nav links (Loop/FAQ). Recorded cuts:
none — see LIMITATIONS.md.

Reading order = objection order (§2): (1) hero one-liner + today/target sub;
(2) live demo proof; (3) problem — ambient authority (R30 root cause);
(4) the loop, 3 steps (define→broker→prove, §4.2 compressed);
(5) ideal mandate YAML vs today's reality (R18); (6) why hooks/CI aren't
enough (R7); (7) where agents already run unattended (R8/R13 compressed);
(8) start: 3 commands + one path/one week shadow CTA (R11/R19);
(9) honest limits (R10 evidence discipline, §5); (10) FAQ from transcript
questions. README mirrors: problem → proof → start → comparison → loop →
limits. Every ideal-state claim carries "today/target" labeling so claims
gates stay green.
