# agentid - pitch deck

Status: draft for founder review, 2026-12-18. Grounded in the founder Q&A
transcript (`agent-identity/intent-work/agentid-founder-qa/`), the agentid-core
repo (README, PRODUCT.md, docs/architecture, LIMITATIONS) and the fundraising
narrative principles from cc-skills-vc-fundraising (Sequoia 10-slide structure,
Maples' three-slide minimum, Rachleff's value-before-growth).

Every number below is either sourced in the repo/transcript or explicitly
labeled ASSUMPTION / TO VALIDATE. Nothing is a customer claim we cannot back.

---

## Slide 1 - Title

**agentid**
*Give agents scoped authority, not your credentials. Deny what exceeds it; prove the rest.*

Apache-2.0 open core · Go 1.27 · offline verification, no hosted service required.
rajat242003@gmail.com · +91 80091 87339 · github.com/rajat397/agentid-core

Speaker note: one sentence - we are the authority broker for AI agents.

## Slide 2 - Company purpose (one line)

**agentid makes every routed, enforce-mode consequential agent action provably authorised, or blocks
it before it executes.**

The "consequential" test: the agent touched money, production, non-public data,
or acted as the principal - and no human reviewed it and it is not trivially
undoable.

## Slide 3 - Problem

Your agent already carries production credentials. Possession of the token is
permission - so every action the token can reach is pre-authorised before
anyone is asked.

That is the gap an auditor finds at 3am: **the token was valid, the action was
never intended**, and afterwards nobody can independently prove who authorised
it.

Public failures make the point better than adjectives:
- Replit's AI agent deleted a production database (July 2025).
- Air Canada was held liable for its chatbot's unauthorised fare promise (2024).
- CSA survey (Jan 2026, 418 IT/security professionals): 65% reported an
  agent-related incident in the past 12 months - data exposure 61%,
  operational disruption 43%, financial loss 35% (vendor-commissioned, so
  directional).

## Slide 4 - The earned secret

**What almost everyone agrees on**: agents need guardrails, so you add hooks,
prompts, or a review step.

**What we believe and few do**: hooks and prompts cannot be the control, because
they run as the agent, under the agent's own authority - and a compromised or
prompt-injected agent can disable, bypass, or rewrite them. The only trustworthy
control sits *outside* the agent at the credential boundary, and it must emit
evidence that stays checkable after the agent, the vendor and the cloud are
gone.

We earned this building the enforcement point itself: operator-owned fields
override agent-supplied ones, credentials never enter the agent process, and
every verdict is signed and hash-chained.

## Slide 5 - Why now

- **Agents are already in production.** G2 (Aug 2025, 1,035 B2B decision
  makers): 57% in production. Wing VC (Dec 2025, 181 enterprise leaders): 56%.
  Battery Ventures (late 2025, 100 CXOs): 33% in production, another 48%
  planning within 12 months. KPMG (2025, 130 US C-suite): 33% have some agents
  deployed. Fully autonomous production action remains rare (Jellyfish: under
  0.2% of ~20M merged PRs), which is exactly the trust gap we close.
- **The tool protocol standardised**: MCP (Anthropic, Nov 2024) made tool-using
  agents ubiquitous - and gave one place to interpose.
- **Regulation and audit are converging**: EU AI Act Articles 12/19 require
  automatic logging and record-keeping; SOC 2 CC8.1 expects authorised-change
  evidence; NIST NCCoE's Feb 2026 draft asks how agents prove authority per
  action (we claim no NIST endorsement).
- **Policy-as-code and CI approval are normal**, so buying agent authority
  infrastructure fits an existing budget line.

## Slide 6 - Solution

Three layers, like a corporate expense policy:

1. **A bounded mandate, signed once** - systems, effect classes, caps, expiry,
   approvers, prohibitions.
2. **Just-in-time approval at thresholds** - the agent stops with full context,
   and the approval is bound to the exact action envelope (digest), not a chat
   message.
3. **A receipt for every verdict** - signed and hash-chained, verifiable
   offline without calling us.

Enforcement: the gate (PEP wrapper / MCP gateway / credential broker) validates
the mandate chain - signatures, attenuation, audience, expiry, revocation,
typed predicates, provenance, budgets - *before* any downstream call, and it
holds the real credential. Only an allow reaches the tool. A deny writes a
receipt too.

> Authorise the agent once at its authority boundary; enforce centrally
> wherever its capabilities are exercised.

## Slide 7 - Product today (honest)

What exists and runs: `agentid compile` (mandate + tools registry -> bundle),
signed bundles, a credential-holding MCP gate that validates and enforces on
routed calls, approval workflows (HTTP review, Slack paging), signed
receipts, `agentid evidence export/verify` for offline audit, and the
playground walkthrough (the narrated flow demo on the site).

What is partial, stated plainly (from LIMITATIONS): revocation is expiry plus
partial status lists; anchoring is operator-scheduled; unwired paths are not
covered; mandate authoring is still fragmented across delegation, profile and
tool mapping files.

Demo: the 8-step journey - principal -> delegation -> agent identity ->
envelope -> local decision -> downstream -> receipt -> offline audit - and the
blocked $1,500 branch that is held, not spent.

## Slide 8 - Market

Top-down (ambition): agent identity and access management is a new layer inside
the IAM and AI-governance budgets - the control plane every company deploying
agents needs before agents touch money, data or production.

Bottom-up (credibility - all ASSUMPTION, TO VALIDATE):

    companies running agents with production credentials in 5 years   ~50,000
    x authority-infrastructure spend per company per month            $500-$5,000
    = annual pool                                                     $0.3B-$3B

The range is the point: we do not have a validated TAM, and we say so. The
assumption to test is willingness to pay for *prevention + portable evidence*
versus existing IAM/SIEM spend.

## Slide 9 - Competition (honest)

| Alternative | What it does | Where it stops |
|---|---|---|
| Harness permissions / hooks (Claude Code, Codex, OpenCode) | block local tool calls | run under the agent's own authority; no signed portable evidence |
| CI/CD approvals and bot accounts | human merge gates | silent on agent discretion mid-pipeline; shared service accounts have no principal |
| OAuth scopes / OIDC | token rights | no intent, constraints, approver or chain to prove |
| Policy engines (OPA-style) | decide policy | no credential custody, approval binding or receipts |
| Agent observability (traces) | record what happened | mutable, vendor-held, after the fact |
| Agent gateways / proxies (LLM and MCP) | route and log | not an authorisation decision point with offline evidence |
| Workload identity (SPIFFE et al.) | who the workload is | not what it may do, or who approved it |

We are not claiming the incumbents are absent; we claim the intersection -
credential custody + local deterministic decision + bound approvals + offline
verifiable receipts across harnesses - is not covered.

## Slide 10 - Moat

A follower can copy the idea in a weekend. What it cannot shortcut is the boring
accumulation: mandate packs per harness, integrations that already work, and
evidence customers keep because it verifies without us.

Standards-based on purpose (OAuth 2.1, RFC 8693, SPIFFE-style identities, NIST
mapping) so adoption is not a proprietary cul-de-sac; open core so the format
can become the default.

## Slide 11 - Business model

Open core (Apache-2.0) - free, local, self-hostable forever; the gate must be
trustable before it is rentable.

Paid (target, TO VALIDATE): a team plan at $500-$2,000/month for hosted
approval workflows, retention and attestation, SSO/RBAC and managed policy
packs, with enterprise pricing custom. PostHog/Supabase-style boundary: free
core, monetise scale, retention, compliance and team control, not the first
successful use.

## Slide 12 - Traction and evidence (no inflation)

- Open-source core with a working enforcement point, 9 harness integrations,
  0 hosted services required.
- Measured gate latency (local, 2026-12-12, n=200): p50 4.0 ms, p95 8.4 ms on
  the deny path including receipt signing.
- Offline evidence verification works (`evidence export` -> `verify`).
- **No paying customers yet. No design partners announced.** That is the gap
  this raise exists to close - we will not dress it up.

## Slide 13 - Team

Solo founder-led. Backend and AI engineer (Goldman Sachs), who has built and
worked on the authentication and authorization layer of multiple critical
production systems - which is exactly the boundary this product enforces.
Open-core, standards-first (Apache-2.0, NIST-aligned mapping). First hire with
this round: one engineer for the mandate-authoring experience.

## Slide 14 - Ask

**Raising $500k pre-seed** on a post-money SAFE, for 12-14 lean months.

Use of funds (proposed):
- 60%: mandate authoring UX + one-pack compilation (the product leap named in
  the founder Q&A), and harness integrations.
- 25%: design-partner motion - 10 teams, one guarded path each, shadow mode
  first; success = 3 of 10 repeat unprompted (kill criterion).
- 15%: evidence packaging (hash chain, retention, attestation) for audit.

Milestones this capital must buy: 3 paying design partners, 10 unprompted
repeat runs, and one auditor accepting an offline bundle as supporting
evidence.

## Appendix A - Risks and how we answer them

| Risk | Honest answer |
|---|---|
| "Hooks are enough" | Sometimes true: a single dev on a laptop in an interactive session is probably fine. Value concentrates in unattended, delegated, money-moving agents where evidence must outlive the harness. |
| "CI already records" | It records which human merged and which account ran the job. It says nothing about agent discretion, bounds, or mid-pipeline actions. |
| "Nobody asks for this" | Buyers do not ask for "agentid receipts" by name; they ask to pass audits and to stop incidents. We map receipts to SOC 2 CC8.1/CC7.2 and EU AI Act 12/19 evidence, without claiming they alone satisfy them. |
| "You are a policy engine" | Policy engines decide; we also hold credentials, bind approvals, and mint portable evidence. |
| "Revocation is incomplete" | True today (expiry + partial status lists). It is in the roadmap, not hidden. |
| "The cloud vendors will do it" | They are building agent identity; we bet on open, offline-verifiable, cross-harness evidence instead of a vendor-held console - and on being usable before procurement. |

## Appendix B - Standards trail

OAuth 2.1 and RFC 8693 (delegation), SPIFFE-style workload identity, NIST NCCoE
Feb 2026 draft (mapped claim by claim in docs/reference/standards-matrix.md, gaps
included, no endorsement claimed), SOC 2 CC7.2/CC8.1, EU AI Act Articles 12/19.

## Appendix C - Sources

- Founder Q&A: agent-identity/intent-work/agentid-founder-qa/transcript.md
- Repo: README.md, PRODUCT.md, docs/architecture/overview.md, LIMITATIONS.md
- Market data in Slide 5 is cited to the surveys named there; treat vendor
  surveys as directional, not census.
- Fundraising structure: Sequoia 10-slide, Maples three-slide minimum,
  Rachleff value-before-growth (cc-skills-vc-fundraising).
