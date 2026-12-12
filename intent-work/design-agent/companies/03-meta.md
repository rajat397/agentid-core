# Meta — how they approach product development and design

*Deep dive #3 of 10 (see COMPANIES.md). Sources fetched 2026-12-12:
engineering.fb.com "Building and testing at Facebook" (Boz, 2012 — full
fetch via Scrapling) and "Research at Facebook" (Herbrich, 2012);
Airlock post (engineering.fb.com, 2014, search excerpt); PlanOut docs
(github.com/facebook/planout); Statsig practitioner account of Meta
rollout tooling (2023, secondary); Karen Huang experimentation-UX case
(raw practitioner portfolio account, 2025 — labeled as such). Internal
design-doc/RFC mechanics at Meta were not fetchable in this pass and are
not asserted.*

## 1. The premise: the path matters, so test every step

Boz's framing (2012, still the canonical statement): you cannot simply
imagine the future and build it, because technology and people co-evolve;
even the next step is hard to choose, specify, transition to, and
validate. Therefore the operating system is **continuous testing with
real people**: hundreds of tests daily, most rolled out to random samples,
network-effect cases launched market-by-market. The cost is acknowledged
explicitly — real users sometimes experience inconsistent, less-polished
product, and Meta accepts that cost deliberately because learning speed
outweighs it. Failed tests are valued outputs, not waste.

## 2. Gatekeeper + QuickExperiment: ship ≠ release

The tooling that makes step 1 safe (Herbrich 2012; corroborated by the
Statsig practitioner account):

- **Gatekeeper** controls who sees beta versions (frontend and backend
  variants), set up by any engineer at any time; granular targeting
  (country, age, device, app version) and **rollback in minutes** —
  surgically (e.g. only Android v222), not globally.
- **QuickExperiment** attaches to a gatekeeper, creates control/test
  groups, and returns detailed readouts across company metrics.
- **Decoupling:** almost every code change is behind a gate or
  experiment, so unfinished features ship to production safely, dogfooded
  internally, and launched only when ready — deployment and release are
  separate decisions with separate controls.
- **Decision rule:** at decision time, objective metrics from real users
  (via SQL-like access to anonymized interaction logs), "like in any
  scientific discipline" (Herbrich).

## 3. Experimentation as a designed language (PlanOut)

Meta open-sourced PlanOut, "a language for describing experimental
designs" (Bakshy & Eckles), with the companion paper *Designing and
Deploying Online Field Experiments*. The transferable idea: experiments
are **specified artifacts** — assignment, triggers, segments, and
exposures declared in a reviewable DSL over the experimentation
platform, rather than ad-hoc code sprinkled at call sites. Design
review applies to the experiment specification itself.

## 4. Measurement integrity (Airlock, mobile A/B)

The Airlock post is the deepest fetched source on experimentation
correctness, and its lessons are design-grade:

- **Assignment ≠ exposure.** Server-assigned variants often never reached
  users (client storage bug silently diverged cohorts). Fix: two-way
  handshake — device requests config, server logs assignment, client
  logs actual use on activation. Analysis keys on *actual* exposure.
- **Log decisions, not just interactions.** A control group may have no
  UI to interact with; log the construction decision separately from
  the interaction, or the control data is uninterpretable (and watch
  selection bias/skew either way).
- **Collision governance:** experiments must not pollute each other —
  exclusivity/dependency rules between concurrent experiments, correct
  control-group logging, and framework speed treated as a design
  constraint (cold-start budget: critical config at startup, heavy work
  deferred).

## 5. Tooling consolidation (2025 practitioner account)

The experimentation-UX case (Huang, 2024–25; practitioner account,
20k live experiments at any moment) shows the mature form: Gatekeeper +
QuickExperiment + MetaConfig unified into one surface with a session
change panel — stage changes across all three tools, review in landing
order, submit once; the platform then runs the three canaries
sequentially. Quantified motivation: sequential manual canaries cost an
estimated $25M/day in lost opportunity. The lesson for design agents:
**workflow friction in the decision tooling itself becomes a measured
product problem**, solved by collapsing surfaces, not exhortation.

## 6. End-to-end pipeline (extracted)

1. Form a hypothesis about the next step (intuition, research, prototype).
2. Specify the experiment as an artifact (PlanOut-style): population,
   exposure, metrics, decision rule.
3. Gate it (Gatekeeper): who sees it, exclusivity vs running experiments.
4. Ship code dark; release gradually to a random sample (or a market).
5. Measure with integrity (assignment + exposure logging, bias checks).
6. Decide on objective metrics; roll out, iterate, or kill — failed
   tests still count as learning.
7. Rollback stays granular and minutes-fast at every step.

## 7. Transferable invariants contributed (→ INVARIANTS.md)

- **M1 Experimentation is the spec.** Hypotheses ship as gated,
  measurable interventions with predeclared decision metrics — not as
  opinions shipped and hoped.
- **M2 Decouple ship from release.** Code deployment and user exposure
  are separate, independently reversible decisions (gates, minutes-fast
  granular rollback).
- **M3 Measurement integrity.** Log assignment *and* exposure; govern
  experiment collisions; a metric you can't trust is worse than none.
- **M4 Decide on real-user objectives.** Decision time cites objective
  metrics from actual usage, accessible to the deciding engineer.
- **M5 Accept the testing cost consciously.** Real-user imperfection
  during tests is a priced, deliberate trade for learning speed.
- **M6 Collapse the decision tooling.** When the experiment workflow
  itself becomes the bottleneck, unify surfaces and automate the
  sequential checks — measure the workflow's cost like a product metric.

*Unverified this pass: Meta's internal design-doc/RFC mechanics,
experiment review boards, and current (post-2023) tooling beyond the
2025 practitioner account.*
