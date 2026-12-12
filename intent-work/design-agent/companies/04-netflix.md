# Netflix — how they approach product development and design

*Deep dive #4 of 10 (see COMPANIES.md). Sources fetched 2026-12-12 via
Scrapling: Netflix Tech Blog GraphQL federation gateway post (design
principles verbatim); Simian Army post (search-excerpted, labeled);
Principles of Chaos Engineering (InfoQ long-form by Netflix authors
Basiri et al., search-excerpted). Culture-deck claims are used only
where corroborated by fetched technical material.*

## 1. Assume failure is the design input

Netflix's stated engineering stance: "we assume failures will happen and
design ways to mitigate the impact" (gateway post, fetched verbatim).
The Simian Army philosophy extends it: failure modes are corner cases
that are poorly tested by construction, so the only way to learn them
is to fail often, in production, under monitoring — Chaos Monkey
randomly terminates production instances during business hours with
engineers standing by, so a 3am Sunday failure is a non-event.

## 2. Chaos engineering as an experimental discipline

The four principles (Basiri et al. via InfoQ long-form):

1. **Build a hypothesis around steady-state behavior.** Define a
   measurable output characterizing normal behavior at the system
   boundary (Netflix: stream starts-per-second, SPS). Hypotheses are
   about *that*, not internal CPU/query metrics.
2. **Vary real-world events.** Sample stimuli from reality: instance
   termination, injected latency, failed requests, dependency failure,
   simulated region loss (Chaos Kong). Historical outage inputs are
   first-class experiment candidates — postmortems feed the corpus.
3. **Run experiments in production.** Staging cannot reproduce the
   steady state that matters; blast radius is minimized instead
   (subset of users, business-hours execution, simulation over literal
   destruction where needed).
4. **Automate experiments to run continuously.** Confidence decays as
   the system changes; one-off game days expire. Chaos Monkey runs
   continuously on weekdays; region exercises run monthly.

Experiment anatomy: define steady state → hypothesize it holds in
control and treatment → introduce real-world variables → try to
disprove by comparing steady states. Outcome is either confidence or a
located weakness — both count as success.

## 3. Component design principles (gateway post, verbatim)

For the federated GraphQL gateway — stated as Netflix-wide best practice:

1. **Single purpose** — narrow scope limits the problem space ("parse
   queries, build/execute plans"; everything else off-box).
2. **Stateless service** — horizontal survival by construction.
3. **Demand controlled** — backpressure is a design property, not an
   incident-time improvisation.
4. **Multi-region** — no single-region fate.
5. **Sharded by functionality** — independent scaling/failure domains.

Plus the schema-governance stance from the same series: schema reflects
the domain (not the database model), designed collaboratively with
review rigor scaled to blast radius, deprecation driven by usage data —
under the cultural tenet **"context over control"**: guidance and
guardrails for teams rather than tight central control of the surface.

## 4. Graceful degradation by criticality

Services carry fallbacks calibrated to criticality: non-critical
dependency failure degrades invisibly (cache-bypass, default content),
critical paths fail over regionally. The design question is never
"does it fail?" but "what does the user experience while it does?"
Latency monkeys and FIT (failure injection testing) exist to verify
those answers empirically, per service, continuously.

## 5. End-to-end pipeline (extracted)

1. Define steady state + SLO-shaped success metric before building.
2. Design single-purpose, stateless, demand-controlled components with
   explicit fallbacks by criticality.
3. Hypothesize resilience; inject real-world failures in production
   (blast-radius-minimized) to falsify or confirm.
4. Automate the experiments; feed postmortem corpus back as stimuli.
5. Govern shared surfaces (schemas/APIs) collaboratively, review rigor
   scaled to blast radius, deprecate by usage data.

## 6. Transferable invariants contributed (→ INVARIANTS.md)

- **N1 Steady-state hypothesis.** Resilience claims are experiments:
  measurable steady state, hypothesis, real-world variables, production
  run, automated continuously.
- **N2 Assume failure; degrade by criticality.** Fallbacks are designed
  per dependency criticality, verified by injection — not hoped.
- **N3 Blast-radius discipline.** Experiments and rollouts minimize
  contained harm by construction (subsets, business hours, simulation
  over destruction where literal risk is unjustified).
- **N4 Single-purpose, stateless, demand-controlled components.**
  Narrow scope, no hidden state, backpressure as a design property.
- **N5 Context over control.** Central guidance + guardrails beat tight
  surface control; boundaries are owned by the teams closest to them.
- **N6 Domain-shaped shared surfaces.** Schemas/APIs model the domain,
  evolve by usage-data-driven deprecation, review rigor ∝ blast radius.

*Unverified this pass: culture-deck specifics beyond corroborated
principles; current Simian Army tooling state; internal design-doc
mechanics at Netflix.*
