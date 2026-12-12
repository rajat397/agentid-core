# OpenAI — how they approach product development and design

*Deep dive #7 of 10 (see COMPANIES.md). Sources fetched 2026-12-12 via
Scrapling/search: "Harness engineering: leveraging Codex in an agent-
first world" (openai.com, fetched full); "How OpenAI's Performance
Factory keeps ChatGPT fast" (backtesting method, fetched excerpt);
"How evals drive the next chapter in AI for businesses" (Specify →
Measure → Improve framing); OpenAI API eval best-practices docs
(search-excerpted). Internal design-doc mechanics were not fetched and
are not asserted.*

## 1. The operating shift: humans steer, agents execute

OpenAI's harness-engineering account (five-month internal experiment:
a shipping product with zero manually-written lines, ~1/10th handwriting
time) states the new division of labor directly: "Humans steer. Agents
execute." The team's primary job becomes designing environments,
specifying intent, and building feedback loops — because the scarce
resource is now human time and attention, not typing speed. Every design
choice below follows from optimizing for that constraint.

## 2. Enforce invariants mechanically, never micromanage implementations

- **Invariants, not implementations:** e.g. "parse data shapes at the
  boundary" is required; *which* library does it is deliberately
  unspecified (the model prefers Zod; they didn't mandate it).
- **Rigid architectural model enforced by linters + structural tests:**
  each business domain = fixed layers (Types → Config → Repo → Service →
  Runtime → UI) with validated dependency directions and a limited edge
  set; cross-cutting concerns enter only through one explicit interface
  (Providers). Rationale stated plainly: "Agents are most effective in
  environments with strict boundaries and predictable structure" — and
  with agents, this architecture is an *early prerequisite*, not the
  thing you postpone until hundreds of engineers.
- **Knowledge as system of record, mechanically kept:** repository
  knowledge (docs/agent-readable context) is validated by dedicated
  linters/CI (up-to-date, cross-linked, structured); a recurring
  "doc-gardening" agent opens fix-up PRs for stale docs. Agent legibility
  is an explicit goal — docs are maintained like code, with entropy
  collection ("garbage collection" of decayed artifacts).

## 3. Evals are the specification (Specify → Measure → Improve)

OpenAI's published operating loop for AI products:

1. **Specify** what "great" means with domain experts: purpose in plain
   terms, end-to-end workflow, per-step success/failure definitions,
   golden example sets encoding expert judgment (a living reference,
   owned cross-functionally — never by technical teams alone).
2. **Measure** against real-world distributions: dedicated environments
   mirroring production pressures, edge cases that are rare-but-costly,
   rubrics kept subordinate to business objectives, LLM graders audited
   by humans, expert review of logs on a schedule.
3. **Improve** via error taxonomy + **data flywheel**: log outcomes,
   route ambiguous/costly cases to experts, fold judgments back into
   evals/prompts/tools. Evals decide launch readiness *and* continue
   post-launch; they complement (never replace) A/B experimentation.

Anti-patterns named in their own docs: vibe-based evals ("seems like
it's working"), generic academic metrics, datasets that don't reproduce
production traffic, ignoring human calibration.

## 4. Backtesting against production history

The Performance Factory account adds the verification discipline for
agent systems: past production incidents become rerunnable suites —
fresh investigator, original signal only, spoiler controls (no saved
notes, no writeups, transcript inspected for leakage), scored on
separate axes (timing, blast radius, causal ranking, uncertainty
calibration). Historical evidence expires; a test is only valid if the
evidence available at decision time is understood and reproduced.

## 5. Throughput changes the merge philosophy (context-bound!)

With agent throughput far exceeding human attention, conventional gates
invert: short-lived PRs, minimal blocking merge gates, flakes handled by
follow-up runs rather than indefinite blocks — corrections are cheap,
waiting is expensive. The authors explicitly bound this: "This would be
irresponsible in a low-throughput environment. Here, it's often the
right tradeoff." Transfer with the bound attached, or not at all.

## 6. End-to-end pipeline (extracted)

1. Specify intent + invariants (boundaries, layer rules, success
   definitions) before generation begins.
2. Build the environment: rigid structure, mechanical enforcement
   (linters/structural tests), legible repo knowledge as system of record.
3. Let agents execute inside invariants; humans steer via specs,
   acceptance criteria, and feedback loops.
4. Verify with evals/backtests on production-shaped distributions;
   keep humans on grading calibration and outcome validation.
5. Compound: garden knowledge, collect entropy, fold production
   outcomes back into eval sets and specs.

## 7. Transferable invariants contributed (→ INVARIANTS.md)

- **O1 Humans steer, agents execute.** Optimize the scarce resource
  (human attention): intent specification + feedback loops over
  implementation authorship.
- **O2 Invariants over implementations.** Enforce boundaries mechanically
  (linters, structural tests); leave mechanism choice open inside them.
- **O3 Evals are the spec.** Golden sets from expert judgment, measured
  on production distributions, continuously post-launch, with a data
  flywheel feeding corrections back.
- **O4 Backtest on spoiled-history discipline.** Historical incidents as
  rerunnable suites with leakage controls and multi-axis scoring.
- **O5 Throughput-adjusted gates.** Merge/review strictness is a
  function of relative throughput of producers vs reviewers — stated
  as a bounded tradeoff, never copied blindly.
- **O6 Knowledge gardening.** Docs/context are maintained mechanically
  (validators + gardening agents); entropy collection is scheduled work.

*Unverified this pass: OpenAI's internal design-doc/RFC mechanics,
frontier-eval governance detail, API deprecation policy internals.*
