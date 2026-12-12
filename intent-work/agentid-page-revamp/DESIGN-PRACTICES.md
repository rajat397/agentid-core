# Top-1% design-doc practices — source list + invariants

*Compiled 2026-12-12 for rebuilding Agentid's ideal-state design as an
exhaustive real-world HLD (not an interview-format exercise). Sources are
primary where possible; each entry says what to steal. Invariants derived
below the list are the contract the `hld` agent and the rewritten design
must obey.*

## Source list

### 1. Google — Design Docs at Google (Malte Ubl, industrialempathy.com)
https://www.industrialempathy.com/posts/design-docs-at-google/
Also: Software Engineering at Google, ch. 4 (Design Docs).

- Anatomy that stuck: **Context and scope → Goals and non-goals → The
  actual design → Alternatives considered → Cross-cutting concerns.**
- System-context diagram first; sketch APIs/storage at the level relevant
  to trade-offs (never copy-paste full schemas — they rot).
- **Degree of constraint** named explicitly (greenfield vs legacy-bound).
- The doc exists to record **trade-offs**; a doc without alternatives is an
  implementation manual, and "write the program instead" is the fix.
- Write a doc when the solution is ambiguous; skip it when it isn't.
- Cross-cutting concerns (security, privacy, observability) get named
  sections; dedicated privacy/security docs are referenced, not duplicated.

### 2. Hello Interview — Delivery Framework (Stefan Mai et al.)
https://www.hellointerview.com/blog/system-design-requirements (fetched via Scrapling 2026-12-12)
Framework breakdowns: https://www.hellointerview.com/learn/system-design/
(mirrored summary: valery.tech/system-design/interview/frameworks/hello-interview/)

- **Requirements first (~5 min):** functional = "users should be able to…",
  prioritized; non-functional quantified ("low latency search, <500ms"),
  chosen from a checklist: CAP, environment constraints, scalability,
  latency, durability, security, fault tolerance, compliance. Top 3–5
  NFRs (interview artifact — the real-world version keeps the full
  catalog and prioritizes explicitly).
- **Estimation only when it changes design** ("ok, so it's a lot" math is
  theater; compute when a number picks between architectures).
- **Entities + API** sketched before boxes-and-arrows.
- **High-level design:** simple first, built endpoint-by-endpoint; note
  complexity callouts verbally, don't layer prematurely. Document only
  design-relevant fields beside the store.
- **Deep dives:** harden against the NFRs, edge cases, bottlenecks —
  proactive by seniority (caching, sharding, fanout trade-offs).

### 3. Amazon — Working Backwards PR/FAQ + 6-pager narrative
https://www.aboutamazon.com/news/workplace/an-insider-look-at-amazons-culture-and-processes
https://workingbackwards.com/concepts/working-backwards-pr-faq-process-v2/

- Start from the **customer experience** (press release ≤1 page: heading,
  customer + benefit, problem, solution, differentiation, getting
  started), then FAQ ≤5 pages: external questions in customer language,
  internal questions anticipating every stakeholder + cost/risk honesty.
- **Brevity is a forcing function**: length limits force hard decisions
  about what matters; appendices carry depth.
- Iterate drafts with reviewers; silent-reading meetings; goal is
  truth-seeking, not selling. Funnel, not tunnel.

### 4. RFC process (industry-standard template)
Survey: Pragmatic Engineer, "Companies Using RFCs or Design Docs"
(blog.pragmaticengineer.com/rfcs-and-design-docs/). Template form below is
a composite of that survey and the widely-copied RFC template (editorial
emphasis that alternatives/open-questions sections do the work is the
survey's point, not a verbatim quote): Problem (with numbers) → Proposal →
Alternatives (≥2, with rejection reasons) → Tradeoffs & risks (incl.
revert path) → Success criteria (baseline + target + date) → Open
questions (real gaps for reviewers).

### 5. ADR — Architecture Decision Records
Martin Fowler bliki (martinfowler.com/bliki/ArchitectureDecisionRecord.html);
AWS Architecture Blog, "Master ADRs" (aws.amazon.com/blogs/architecture/).

- One decision per record; context/forces, alternatives with pros/cons,
  consequences, confidence level, reevaluation triggers.
- Numbered, immutable once accepted; superseded by linking, never edited.
- Lives in the repo (`doc/adr/`), markdown, diffable like code.
- Design doc explores options; ADR records the decision (separate the two).

### 6. Netflix engineering principles (Netflix Tech Blog)
E.g. "How Netflix Scales Its API with GraphQL Federation" (gateway design
principles) and the "context over control" culture notes.

- Gateway principles: **single purpose, stateless, demand-controlled,
  multi-region, sharded by function**; assume failures, design mitigations.
  (Verified against the gateway post excerpts 2026-12-12; full text
  returned 403 on direct fetch that day — treat principle wording as
  summarized, not quoted.) **Deviation flagged:** this repo's design
  defers multi-region evidence chains (D4) despite the principle —
  deliberate, recorded in the design doc §5/§11.
- Schema-first, domain-shaped APIs; collaborative design review with
  rigor scaled to blast radius; deprecation driven by usage data.
- Context over control: give teams guidance + guardrails, not mandates.

### 7. Stripe writing culture (Pragmatic Engineer, "Inside Stripe's
Engineering Culture Part 2"; Trailhead write-ups — secondary reporting,
synthesis below is ours, not Stripe's stated doctrine)

- Writing is leverage: vastly more people consume than produce. Leaders
  write regularly; long-form artifacts are the durable record — chat is
  explicitly not a repository.
- Docs-first developer experience: if it isn't written/documented,
  onboarding and velocity pay for it measurably.

### 8. DDIA reliability discipline (Kleppmann, *Designing Data-Intensive
Applications*) — background invariant source, already used in this repo

- At-least-once is the honest default; exactly-once is end-to-end
  idempotence + deduplication design, never a transport property.
- Trade-offs (latency vs durability vs consistency) are the design.

## Invariants (the contract)

Derived from the sources above; the `hld` agent and every design it
produces must obey these. Each invariant cites its sources.

1. **Trade-offs are the document.** Every major decision names ≥1 serious
   alternative and why it lost. A design with no alternatives considered
   is an implementation manual, not a design. [Google, RFC]
2. **Goals and non-goals are explicit.** Non-goals are plausible goals
   consciously rejected — never negations ("shouldn't crash"). [Google]
3. **Exhaustive requirements, prioritized — never top-N truncation.**
   Full functional catalog grouped by actor; NFRs quantified or marked
   TBD-with-owner. Interview time-boxes ("top 3–5") do not apply to
   real design docs. [Hello Interview checklist, de-interviewed]
4. **Estimation only where it changes a decision — then show the math.**
   Every published number carries assumptions (volume, unit size, peak
   factor) and method (machine, date, harness) or is labeled a target.
   [Hello Interview, R10 discipline]
5. **Start from the user experience, work backwards.** Name the exact
   customer segment, the getting-started path in commands, and the
   benefit in the customer's language before components. [Amazon PR/FAQ]
6. **Simple high-level first, endpoint-by-endpoint.** One walkthrough per
   core flow against the API surface; complexity enters only in deep
   dives, each tied to a named NFR or failure. [Hello Interview]
7. **Failure semantics are design.** Every component states behavior when
   it (and its dependencies) fail; no silent fail-open; assumptions of
   failure are explicit. [Netflix, DDIA]
8. **Decisions are immutable records.** Load-bearing choices become ADRs:
   context, alternatives, consequences, confidence, reevaluation
   triggers; supersede by link, never by edit. [Fowler, AWS ADR]
9. **Every proposal names its revert path and success criteria.**
   Baselines + targets + dates, or an explicit "no revert path exists"
   flag. Open questions are real gaps with owners, not rhetoric. [RFC]
10. **Cross-cutting concerns are named sections.** Security, privacy,
    observability, cost, compliance — addressed or explicitly deferred
    with rationale; never assumed. [Google]
11. **Degree of constraint is stated.** Greenfield choices vs inherited
    constraints (legacy, standards, platform) are separated so reviewers
    know which trade-offs were actually available. [Google]
12. **Single-purpose, stateless-where-cheap components.** Prefer
    stateless decision paths, demand-controlled surfaces, and sharding
    by function over shared-state cleverness. [Netflix]
13. **The doc lives in the repo and versions like code.** Markdown,
    diffable, status + history header; chat threads are not records.
    [Stripe, Fowler]

## Anti-patterns (from the same sources)

- Requirements laundry lists with no prioritization (interview) or
  top-N truncation passed off as completeness (our prior draft).
- Back-of-envelope QPS theater that doesn't change any decision.
- Copy-pasted full schemas/APIs that rot on contact with code.
- Implementation manuals: steps without trade-offs.
- Metrics without method/machine/date; survey numbers without samples.
- Length as thoroughness theater (Amazon: brevity forces decisions;
  depth belongs in appendices and linked artifacts).
