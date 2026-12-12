# Transferable invariants — how top-1% orgs approach product development & design

*Status: v1 seeded from DESIGN-PRACTICES.md (prior round: Google/HI/
Amazon/RFC/ADR/Netflix/Stripe/DDIA synthesis) + company #1 Google deep
dive. Provisional until cross-company confirmation (companies 2–10 in
COMPANIES.md). Each invariant: statement, sources, and what it demands of
a design doc / agent output. This doc is the direct input to the design
agent (`agent` conversion is the final pipeline step).*

## The invariants

1. **Trade-offs are the document.** Every load-bearing choice names ≥1
   serious alternative and the requirement/trade-off that killed it. A
   design without alternatives is an implementation manual. [Google, RFC]
2. **Goals and non-goals explicit.** Non-goals are plausible goals
   consciously rejected (not negations). [Google]
3. **Exhaustive requirements, prioritized — never top-N truncation.**
   Full functional catalog grouped by actor; NFRs quantified or
   TBD-with-owner. Interview time-boxes do not apply to real design. [HI
   checklist de-interviewed]
4. **Estimation only where it changes design — with shown math.**
   Assumptions (unit sizes, peak factors) and method (machine, date,
   harness) travel with every published number, or it is labeled target.
   [HI, R10 discipline]
5. **Start from the user experience; work backwards.** Exact customer
   segment, benefit in customer language, getting-started in commands —
   before components. [Amazon PR/FAQ]
6. **Simple high-level first, endpoint-by-endpoint.** One walkthrough per
   core flow; complexity enters only in deep dives tied to named NFRs or
   failures. [HI]
7. **Failure semantics are design.** Per-failure chosen behavior,
   stated plainly; no silent fail-open; durability promises and failure
   rows must not contradict each other. [Netflix, DDIA]
8. **Decisions are immutable records.** Load-bearing choices become
   ADRs: context, alternatives, consequences, confidence, reevaluation
   triggers; supersede by link, never edit. [Fowler, AWS ADR]
9. **Revert paths + success criteria with baselines/targets/dates.**
   Rollback stated or its absence flagged; open questions are real gaps
   with owners and next evidence. [RFC process]
10. **Cross-cutting concerns are named sections.** Security, privacy,
    observability, cost, compliance — addressed or deferred with
    rationale, never assumed. [Google]
11. **Degree of constraint stated.** Greenfield choices separated from
    inherited constraints (legacy, standards, platform contracts). [Google]
12. **Single-purpose, stateless-where-cheap components.** Prefer
    stateless decision paths, demand-controlled surfaces, function-sharded
    scaling over shared-state cleverness. [Netflix]
13. **The doc lives in the repo and versions like code.** Markdown,
    status + history header; chat is not record. [Stripe, Fowler]
14. **Ambiguity gates the doc (G1).** Writing effort is earned by
    solution ambiguity; obvious work goes straight to code. [Google]
15. **Error budgets govern velocity (G5).** Reliability is quantified as
    a spendable budget that binds release/promotion decisions — the
    mechanism, not the aspiration. [Google SRE]
16. **Small reviewable units are the throughput mechanism (G4).**
    Design review makes big decisions async; implementation proceeds as
    small, fast-reviewed changes. [Google eng practices]
17. **Simplicity is priced (G6).** Complexity must argue for itself
    against an explicit simplicity principle. [Google SRE]
18. **Customer-backwards spec (A1).** Write the launch announcement and
    the hard questions before the system; naming the exact customer
    segment is a gate, not decoration. [Amazon PR/FAQ]
19. **Brevity forcing function (A2).** Hard page limits on the decision
    document (appendices carry depth) force the important trade-offs to
    surface instead of hiding in volume. [Amazon 6-pager]
20. **Silent-read narrative review (A3).** Decisions happen in structured
    prose debate (silent read → page-by-page), aimed at truth-seeking,
    not selling. Slides gloss; prose exposes. [Amazon]
21. **Mechanisms over intentions (A4).** Encode successful behavior as
    repeatable mechanisms (templates, review rituals, gates) that
    survive personnel rotation; good intentions do not scale. [Amazon]
22. **Reversibility classification (A5).** Label decisions one-way vs
    two-way doors; deliberation spend is proportional to
    irreversibility. [Amazon]
23. **Experimentation is the spec (M1).** Hypotheses ship as gated,
    measurable interventions with predeclared decision metrics.
    [Meta]
24. **Decouple ship from release (M2).** Deployment and user exposure are
    separate, independently reversible decisions; rollback is granular
    and minutes-fast. [Meta]
25. **Measurement integrity (M3).** Log assignment *and* exposure;
    govern experiment collisions; distrust metrics that can't prove
    their cohorts. [Meta Airlock]
26. **Decide on real-usage objectives (M4).** Decision time cites
    objective metrics from actual users, accessible to the decider.
    [Meta]
27. **Price the testing cost (M5).** Real-user imperfection during tests
    is a conscious, quantified trade for learning speed. [Meta]
28. **Collapse decision tooling (M6).** When the experimentation
    workflow itself bottlenecks, unify its surfaces and automate the
    sequential checks; measure the workflow like a product. [Meta 2025]
29. **Steady-state hypothesis (N1).** Resilience claims are experiments:
    measurable steady state, hypothesis, real-world variables,
    production run, automated continuously. [Netflix chaos principles]
30. **Assume failure; degrade by criticality (N2).** Fallbacks designed
    per dependency criticality and verified by injection. [Netflix]
31. **Blast-radius discipline (N3).** Experiments and rollouts minimize
    contained harm by construction (subsets, hours, simulation over
    destruction where literal risk is unjustified). [Netflix]
32. **Single-purpose stateless components (N4).** Narrow scope,
    statelessness, demand control/backpressure as design properties.
    [Netflix gateway principles]
33. **Context over control (N5).** Guidance + guardrails for owning
    teams beat tight central control of shared surfaces. [Netflix]
34. **Domain-shaped shared surfaces (N6).** Schemas/APIs model the
    domain; deprecate by usage data; review rigor ∝ blast radius.
    [Netflix federation governance]
35. **Writing is leverage (S1).** Produce durable artifacts because
    consumption ≫ production; leaders model it; chat is never the
    record. [Stripe]
36. **Named surface-review gates (S2).** The primary product surface
    (e.g. the public API) gets an explicit review gate before exposure.
    [Stripe API review — existence verified, internal rules paywalled]
37. **Docs are a product surface (S3).** Documentation quality is built
    and measured like product; build custom tooling when off-the-shelf
    fails stated criteria (secure, performant, easy to create/find).
    [Stripe Trailhead]
38. **Findability is engineered (S4).** One indexed home for records;
    scattering is a measured failure mode. [Stripe]
39. **Production-traffic weighting (AN1).** Parity/quality claims use
    production-frequency denominators, not suite case counts. [Anthropic]
40. **Shape-over-content comparison (AN2).** Where payloads are private,
    compare stage checkpoints + diff fingerprints, never content.
    [Anthropic]
41. **Inner/outer verification loops (AN3).** Fast sandbox iteration,
    human-reviewed seam, production confirmation by fingerprint
    frequency; mistakes recorded as memory. [Anthropic]
42. **Generator–verifier asymmetry (AN4).** Architect for cheap
    verification; generation may be sloppy, verification must not be.
    [Anthropic]
43. **Proportional public governance (AN5).** Risk controls scale with
    capability thresholds; commitments are published goals graded
    openly, including misses. [Anthropic RSP]
44. **The old system is the verifier (AN6).** In migrations, shadowed
    production is ground truth; suites are necessary, radically
    insufficient. [Anthropic]
45. **Humans steer, agents execute (O1).** Optimize the scarce resource
    (human attention): specify intent + feedback loops, not code.
    [OpenAI harness engineering]
46. **Invariants over implementations (O2).** Enforce boundaries
    mechanically (linters/structural tests); leave mechanism choice
    open inside them. Rigid structure is an early prerequisite with
    agents, not a late refactor. [OpenAI]
47. **Evals are the spec (O3).** Golden sets encode expert judgment;
    measure on production distributions; continue post-launch with a
    data flywheel. [OpenAI]
48. **Backtest with spoiler control (O4).** Historical incidents as
    rerunnable suites; fresh actor, original signal only, multi-axis
    scoring. [OpenAI Performance Factory]
49. **Throughput-adjusted gates (O5).** Review/merge strictness is a
    function of producer-vs-reviewer throughput — a bounded tradeoff,
    stated with its bound. [OpenAI]
50. **Knowledge gardening (O6).** Docs/context maintained mechanically
    (validators + gardening agents); entropy collection is scheduled
    work. [OpenAI]
51. **Goodput over utilization (DM1).** Measure useful work / elapsed;
    at scale, recovery-from-replica beats checkpoint-to-storage.
    [DeepMind Gemini]
52. **Deterministic replay substrate (DM2).** Determinism converts
    rare silent faults into isolable, debuggable events. [DeepMind SDC]
53. **Single-controller mental model (DM3).** One logical program over
    the fleet; partitioning/scheduling pushed to compilers/frameworks.
    [DeepMind JAX/Pathways]
54. **Reproducibility tiers (DM4).** Replicable (same artifacts) vs
    reproducible (same findings) — publish both bars explicitly with
    code, seeds, hyperparams, eval scripts, versioned environments.
    [ML reproducibility standards]
55. **Scale changes failure math (DM5).** MTBF shrinks with fleet size;
    design for constant failure (standbys, rolling maintenance).
    [DeepMind]
56. **Same program, every scale (DM6).** Research code that debug-runs
    small runs unchanged at massive scale — configuration change only.
    [DeepMind Podracer]
57. **Sans-IO separation (CF1).** Pure state-machine cores; IO/host
    concerns at integration edges. [Cloudflare quiche]
58. **Minimal assumptive APIs (CF2).** Expose complexity through a
    minimal API without supposing the application. [Cloudflare]
59. **Battle-test, then open-source (CF3).** Internal production proof
    precedes external release; openness recruits implementers as
    correctness oracles. [Cloudflare tokio-quiche]
60. **Design from deployment feedback (CF4).** Documents, code, and live
    deployment iterate together; early APIs break by design as
    experience accrues. [Cloudflare QUIC]
61. **Publish the debugging trail (CF5).** Packet-level failure
    narratives, wrong turns included, are durable design assets.
    [Cloudflare]
62. **Fuse disciplines at inception (AB1).** Product, design, and
    engineering leads co-own from problem definition; design is never
    a downstream service. [Airbnb EPD]
63. **Shared language before scale (AB2).** Build the common vocabulary/
    component system before team count makes divergence unaffordable;
    one-offs accrue tracked debt. [Airbnb DLS]
64. **Components as living system (AB3).** Define once (design + code,
    same name/behavior everywhere), evolve independently under
    required/optional contracts. [Airbnb]
65. **Tool the gaps (AB4).** Invest in internal tooling that closes
    cross-discipline friction; neglect, not opposition, kills systems.
    [Airbnb]
66. **Code as design medium (AB5).** Assets carrying logic+data shrink
    handoff specs; vision-to-reality steps compress. [Airbnb]

## Pipeline (how the orgs go from idea to shipped, end-to-end)

Synthesized across sources; per-company evidence in `companies/NN-*.md`:

1. **Frame** — customer/problem definition (PR/FAQ or design-doc context);
   ambiguity check decides doc depth. [Amazon, Google]
2. **Specify** — exhaustive requirements + quantified NFRs; non-goals
   named; estimation only where it picks architectures. [HI, Google]
3. **Design** —context diagram, endpoint walkthroughs, data/API sketches;
   alternatives enumerated with rejection trade-offs. [Google, HI]
4. **Decide** — consensus review (silent-read + debate per Amazon;
   async doc review per Google); decisions recorded as ADRs. [Amazon,
   Google, Fowler]
5. **Harden** — deep dives vs NFRs/failures; failure matrix; cost model;
   rollout + revert + success criteria. [HI, Netflix, RFC]
6. **Build small** — small reviewable changes; verify continuously
   (tests, shadow/canary, SLOs). [Google]
7. **Operate** — error budgets govern velocity; toil automated/capped;
   simplicity defended; receipts/incident learnings feed back to step 1.
   [Google SRE; Anthropic loops to confirm in company #6 dive]

Amazon additions to the pipeline: step 1 is literally a written launch
announcement + FAQ (WhatsApp-style customer framing), step 4's review is
a silent-read narrative meeting, and every decision in steps 3–5 carries
a reversibility label (A5).

## Cross-source confirmations (second pass, 2026-12-12)

Invariants now confirmed by ≥2 companies (single-source groups remain
provisional):

- **Trade-offs documented with rejected alternatives (I1):** Google +
  Amazon (FAQ alternatives) + Stripe (gavel-block tradeoff docs). Confirmed.
- **Reviews as the decision mechanism (8/20/36):** Google CL review +
  Amazon silent-read + Stripe API gavel blocks converge on structured
  async review before exposure. Confirmed pattern.
- **Failure semantics designed, not assumed (7):** Netflix (assume
  failure) + DeepMind (constant failure at scale) + Cloudflare
  (deployment feedback). Confirmed.
- **Measured denominators (4/39):** Hello Interview method + Anthropic
  production-weighted parity + DeepMind goodput arithmetic. Confirmed.
- **Docs as durable record (13/35/38):** Google (organizational memory)
  + Stripe (writing leverage, findability). Confirmed.
- **Simplicity/static structure enables speed (17/57):** Google SRE
  simplicity + Cloudflare sans-IO + OpenAI rigid layers converge:
  constrained structure is what lets agents/teams move fast. Confirmed.

Still single-source (treat as hypotheses until a second org confirms):
22 (reversibility labels — Amazon only), 27 (priced testing cost — Meta
only), 41 (inner/outer loops — Anthropic only), 53 (single-controller —
DeepMind/Google-infra specific), 62–66 (Airbnb EPD/DLS specifics).

## Status

- Companies mined: 10/10 — pipeline complete (Google, Amazon, Meta,
  Netflix, Stripe, Anthropic, OpenAI, DeepMind, Cloudflare, Airbnb).
  Invariants 14–17 (Google), 18–22 (Amazon), 23–28 (Meta), 29–34
  (Netflix), 35–38 (Stripe), 39–44 (Anthropic), 45–50 (OpenAI), 51–56
  (DeepMind), 57–61 (Cloudflare), 62–66 (Airbnb) — single-source groups,
  provisional until
  confirmed by ≥1 more org; invariants 1–13 carry multi-source synthesis
  from the prior DESIGN-PRACTICES round. Note: N4's multi-region element
  is deliberately *not* adopted for evidence chains (design D4) —
  invariant stands for stateless serving components, deviation recorded
  in DESIGN-PRACTICES.
- Pipeline complete: all 10 companies mined. Invariants 1–13 were
  multi-source synthesis from the prior round; 14–66 are per-company
  groups. Converted 2026-12-12 into the `design-agent` subagent
  (`~/.config/opencode/agent/design-agent.md`, verified via
  `opencode agent list`): 7-step pipeline (frame→specify→design→decide→
  harden→build small→operate), compact 66-invariant index, three modes
  (design/review/deep-dive), honesty rules, extended self-audit. The
  earlier `hld` specialist remains for design-doc-only work.
