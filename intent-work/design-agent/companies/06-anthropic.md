# Anthropic — how they approach product development and design

*Deep dive #6 of 10 (see COMPANIES.md). Sources fetched 2026-12-12 via
Scrapling: anthropic.com/engineering index; "Migrating our Messages API
to Rust" (anthropic.com/research/migrating-api-to-rust, full text);
Responsible Scaling Policy page (anthropic.com/responsible-scaling-policy).
The Rust migration post is the richest fetched source on AI-era
verification design; RSP material is governance-as-design-input.*

## 1. The engineering stance: research → production, verified

Anthropic's engineering team "translates research into production
systems" and publishes how it builds, evaluates, and deploys AI agents
at scale (engineering index, fetched). Two fetched artifacts define the
transferable practice: the Messages API Rust migration (verification
architecture) and the Responsible Scaling Policy (governance design).

## 2. Production itself is the verifier (Rust migration)

Context: the Messages API (primary customer + own-apps surface) grew
~1,800× from early 2024; Python overhead per request (object churn
across validate → prompt-build → tokenize → classify → stream) forced a
Rust rewrite (~70% less CPU/request, ~20% median time-to-first-token
improvement per the post). The hard part was not the rewrite — it was
proving parity:

- **Tests lied by omission:** the Rust API passed ~98% of its tests yet
  only ~25% of inputs matched on production traffic. Test suites weight
  cases evenly; production weights bugs by trigger frequency. A single
  common bug (e.g. emoji escaping differences in JSON tool calls)
  dominated real mismatches while invisible to the suite.
- **Determinism assumptions fail:** Claude is nondeterministic, requests
  must count once toward limits/billing, and user text must not be read
  by engineers. Standard shadowing (run twice, compare outputs) violates
  all three constraints.
- **Solution — run the model once, replay its output to both versions,**
  and compare every stage before/after the model call exactly. Small
  deviations that never error still change what customers receive.

## 3. Privacy-by-shape diffing (checkpointing + fingerprints)

Without reading user content, they recorded the *shape* of each
difference:

- **Checkpointing:** both versions execute identical step sequences;
  compare step-by-step (and piece-by-piece inside the prompt). First
  divergence localizes the bug.
- **Fingerprints:** (step, piece, first-differing offset, length delta)
  group identical bugs across hundreds of thousands of diff records into
  one triageable kind. Records carry shape, never text.

## 4. Verification loops (inner/outer/memory)

- **Inner loop (agents, sandbox):** fast local checks (input check
  without model calls runs <1s; output check against a fake model) let
  coding agents iterate fixes safely; wrong guesses cost seconds.
- **Seam = human PR review.** Fixes cross to production only after
  engineer review — "engineers focus on proposed fixes rather than
  guesses."
- **Outer loop (production):** shadow comparison on live traffic with
  per-request *facts* (model/features used, never text) so fixes are
  validated by fingerprint frequency with/without the fix.
- **Memory loop:** mistakes recorded so agents learn over time;
  coordinator agents group new diff kinds every 10–30 minutes and assign
  workers; humans can steer in a shared channel.
- Foundational observation (related Anthropic harness writing, fetched
  via the post's related-articles line): many problems have a
  **generator–verifier gap** — verifying correctness is easier than
  generating it. The whole loop architecture exploits that asymmetry.

## 5. Governance as a designed system (Responsible Scaling Policy)

RSP v1 (Sep 2023), iterated publicly to v3.x by 2026. Design principles
stated on the page: risk governance should be **proportional, iterative,
and exportable**. Mechanisms:

- Capability thresholds trigger escalating safeguards (predeclared).
- **Frontier Safety Roadmap**: public goals "intended to be ambitious,
  yet achievable… rather than hard commitments, public goals we openly
  grade our progress towards" — including honest non-completion
  reporting (fetched page states completed vs not-completed subgoals).
- Versioned public policy with redlines — governance itself is a
  versioned artifact subject to diff review.

## 6. End-to-end pipeline (extracted)

1. Build research→production with evals as the spec (parity metrics
   defined before migration, not after).
2. Verify against production reality (shadow on live-shaped traffic),
   not only suites; weight bugs by production frequency.
3. Compare shapes, not content, where privacy forbids reading payloads.
4. Loop agents inside sandbox verification; humans gate the seam to
   production; outer loop confirms by fingerprint frequency.
5. Publish governance commitments with thresholds + graded progress —
   external accountability as a design constraint.

## 7. Transferable invariants contributed (→ INVARIANTS.md)

- **AN1 Production-traffic weighting.** Test suites weight cases evenly;
  production weights bugs by trigger frequency. Parity claims need
  production-shaped denominators.
- **AN2 Shape-over-content comparison.** Where payloads are private,
  compare stage checkpoints + diff fingerprints (where/how big), never
  content.
- **AN3 Inner/outer verification loops.** Fast sandbox iteration for
  agents, human-reviewed seam, production outer loop confirming by
  fingerprint frequency; mistakes recorded into memory.
- **AN4 Generator–verifier asymmetry.** Architect for cheap verification
  (checkpoints, fingerprints, deterministic comparators) and let
  generation be sloppy — verification is the scalable half.
- **AN5 Proportional, iterative, public governance.** Risk controls
  scale with capability thresholds; commitments are published goals
  graded openly, including misses.
- **AN6 The verifier is the old system.** In migrations, production
  itself (shadowed) is the ground truth — suites are necessary and
  radically insufficient (~98% green / ~25% matched).

*Unverified this pass: harness/memory system-design posts beyond index
lines; RSP internal enforcement mechanics; Claude Code internal
development process.*
