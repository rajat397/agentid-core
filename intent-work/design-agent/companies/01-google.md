# Google — how they approach product development and design

*Deep dive #1 of 10 (see COMPANIES.md). Sources fetched 2026-12-12:
"Design Docs at Google" (Malte Ubl, industrialempathy.com — full text via
Scrapling); Google Engineering Practices index (google.github.io/
eng-practices); Google SRE Book online edition (sre.google — TOC +
SLO chapter fetched). Claims beyond these are labeled inference.*

## 1. The design doc is the front door

Google's central practice: before coding a non-trivial system, the
author(s) write a design doc — "relatively informal," created before
embarking on the project, documenting high-level implementation strategy
and key decisions **with emphasis on trade-offs**. The stated rationale
(Ubl): engineers produce solutions to problems, not code per se; prose
communicates problems/solutions at higher level than code, earlier —
when changes are still cheap.

**When a doc is worth it (the ambiguity test):** write one when the
solution space is ambiguous (complexity of problem or solution). A doc
that merely says "this is how we will implement it" — an implementation
manual with no trade-offs — is the canonical failure: write the program
instead. The doc decision itself is a cost/benefit trade-off (consensus +
senior review vs authoring effort).

**Six functions beyond recording the design** (Ubl's list — the doc as an
organizational instrument, not just a spec):

1. Early identification of design issues while changes are cheap.
2. Achieving organizational consensus around a design.
3. Ensuring cross-cutting concerns get considered.
4. Scaling senior engineers' knowledge into the org.
5. Forming organizational memory around decisions.
6. Serving as a summary artifact in an engineer's technical portfolio.

## 2. Anatomy that stuck

- **Context and scope** — objective background, succinct, links over
  duplication. Explicitly *not* a requirements doc.
- **Goals and non-goals** — short lists; non-goals are plausible goals
  consciously rejected (e.g. "ACID compliance" as a considered non-goal),
  not negations like "shouldn't crash."
- **The actual design** — overview first, then detail, with a
  system-context diagram; APIs and data storage sketched at trade-off
  relevance (full schemas deliberately avoided — they rot); code/pseudo-
  code rarely, only for novel algorithms (link prototypes instead).
- **Degree of constraint** — named explicitly: greenfield (define rules
  to zoom in) vs legacy-bound (enumerate moves, compose creatively).
- **Alternatives considered** — one of the most important sections:
  succinct on losers, explicit on trade-offs that killed them.
- **Cross-cutting concerns** — security, privacy, observability as named
  sections; privacy/security reviews engaged early (reviews required by
  launch; best practice is day-one engagement). Dedicated docs are
  referenced, not duplicated.

Secondary structure used by practitioners (Ryan Madden's Google-derived
template): title + status metadata → purpose (1–2 sentences) → background
→ overview → detailed design (sized by discussion-worthiness: anything
that would provoke significant code-review discussion belongs here) →
alternatives → secondary sections (testing, deployment, monitoring) →
document history table.

## 3. Review culture as the throughput mechanism

The public Engineering Practices docs are two halves — **Code Reviewer
Guide** and **Change Author's Guide** — built around the changelist (CL)
as the unit of work: one small, self-contained change per CL, reviewed
before it lands. Terminology is standardized (CL, LGTM) precisely so
norms travel. The design implication: throughput at Google scale comes
from *small reviewable units + fast, legible review*, not from big-bang
merges after long design phases. Design docs feed this by making the
big decisions reviewable async, before CLs exist.

## 4. SRE: reliability as a governed budget, not a vibe

The SRE Book's table of contents is itself the operating philosophy:
**Embracing Risk** (ch. 3) → **Service Level Objectives** (ch. 4) →
**Eliminating Toil** (ch. 5) → **Monitoring** (golden signals, ch. 6) →
**Automation evolution → Release engineering → Simplicity** (ch. 7–9).
Transferable mechanisms:

- **SLOs + error budgets govern release velocity.** Reliability is a
  quantified budget teams may spend; exceeding it pauses feature work.
  Risk is embraced by arithmetic, not by optimism.
- **Toil is capped and measured** (the famous ≤50% rule from SRE
  practice): operational work above the cap gets automated or dropped.
- **Simplicity is an explicit principle** (ch. 9), on par with
  reliability — complexity must argue for its existence.
- Release engineering treats rollout itself as a designed system
  (canarying, gradual exposure), not a deploy event.

## 5. End-to-end: design → implementation pipeline (extracted steps)

1. Sense ambiguity; if high, write the design doc before code.
2. Author context/goals/non-goals; name the degree of constraint.
3. Sketch context diagram, APIs, storage at trade-off level.
4. Enumerate alternatives; record rejection trade-offs.
5. Engage cross-cutting reviewers early (security/privacy/observability).
6. Reach consensus async via review; record decision + memory.
7. Implement as small CLs; fast legible review (reviewer/author guides).
8. Operate under SLO/error-budget governance; automate toil; keep it simple.

## 6. Transferable invariants contributed (→ INVARIANTS.md)

- **G1 Ambiguity-gated docs:** doc cost must be earned by solution
  ambiguity; manuals without trade-offs are waste.
- **G2 Six functions:** a design doc also does consensus, cross-cutting
  coverage, knowledge scaling, and organizational memory (name them).
- **G3 Sketch, don't copy:** APIs/schemas at decision relevance; full
  definitions rot — link code/prototypes instead.
- **G4 Small reviewable units:** throughput = small changes + fast
  legible review; design review makes big decisions async-cheap.
- **G5 Error budgets govern velocity:** reliability quantified as a
  spendable budget binding release decisions.
- **G6 Simplicity is a priced feature:** complexity needs justification
  against an explicit simplicity principle.

*Unverified/omitted: internal launch-review mechanics and current
org-specific gates were not in fetched sources; not asserted here.*
