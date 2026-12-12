# Amazon — how they approach product development and design

*Deep dive #2 of 10 (see COMPANIES.md). Sources fetched 2026-12-12 via
Scrapling: workingbackwards.com PR/FAQ process + narratives pages (by
Colin Bryar/Bill Carr, creators of the Amazon mechanisms described);
aboutamazon.com culture/processes post. Search-excerpt material is
labeled; anything not fetched is marked unverified.*

## 1. Working Backwards: the press release comes first

Most major Amazon products since 2004 were created through Working
Backwards: write the press release and FAQ **before** building the
product. The press release (≤1 page) is written for the customer, in
customer language:

- **Heading** — product name a customer understands; one-sentence
  subheading naming exact customer segment + benefit (segment precision
  is critical: "everyone" is a failed answer).
- **Summary** — outlet/city/date framing with launch-date meaning.
- **Problem** — from the customer's point of view; sized honestly
  (population × willingness to pay — small TAM kills the idea early).
- **Solution** — direct address of the primary need, in enough detail to
  be falsifiable; **must name today's substitutes and why they fall
  short** — differentiation is stated, not implied.
- **Quotes + getting started** — spokesperson quote, hypothetical
  customer quote, trivially easy start path.

The discipline's core mechanic, in Amazon's own framing: it is a forcing
function for clarity of thought — "start with the customer and work
backwards… harder than it sounds."

## 2. The FAQ is the map (and the dragons)

The FAQ (≤5 pages) does the analytical work the PR deliberately omits:

- **External FAQs** — questions customers/press will ask (how it works,
  warranty/returns/install), answered in plain language with real detail.
- **Internal FAQs** — anticipated leadership/stakeholder questions across
  finance, marketing, support, ops, HR, legal; plus the hard build
  questions: cost, difficulty, schedule, risks, success/failure
  conditions, alternatives already considered.
- Honest difficulty assessment is mandatory — optimism is a review
  failure mode ("not looking through rose-colored glasses").

## 3. The 6-pager and the narrative meeting

For decisions beyond a single product, Amazon runs on six-page narrative
documents (appendices unlimited beyond page six):

- **Page limit as forcing function** — forces teams to identify the facts,
  observations, problems, and opportunities that matter, and makes
  reading cheap enough for high-quality debate.
- **Silent reading first (15–20 min)**, participants annotating with
  questions/comments, then page-by-page debate. The meeting's goal is
  truth-seeking and improving the idea — explicitly *not* selling it
  for a thumbs-up/down.
- **Reviewer evaluation is objective**: customer clearly defined?
  problem defined? solution addresses it? will customers change
  behavior? better/cheaper/faster than substitutes on which dimension?
  TAM/payback sufficient? constraints (business/resource/technical/
  legal) named? (workingbackwards.com reviewer checklist)
- Slides gloss over critical details (design/presentation bias); prose
  exposes weak reasoning. The switch from slides to narratives was
  itself run as an experiment — and classified as a **two-way door**
  decision (reversible, so just try it).

## 4. Process mechanics (how ideas survive contact)

- **Funnel, not tunnel:** many PR/FAQs enter; most are eliminated early.
  A tunnel (every idea gets built) is the anti-pattern.
- **Draft iteration is the work:** strong PR/FAQs iterate 10+ drafts
  with ~5+ executive reviews; early drafts (small authoring group ~10)
  have visible holes that research fills before wider review.
- **Mechanisms over intentions:** good intentions don't scale; repeatable
  mechanisms (PR/FAQ template, silent-read meetings, bar-raiser hiring —
  concept confirmed present in Amazon's canon via workingbackwards.com
  navigation; bar-raiser mechanics not fetched in this pass) carry the
  culture when people rotate.
- **Input metrics** are a named Amazon mechanism family (manage inputs
  you control rather than lagging outputs) — concept confirmed via
  workingbackwards.com; operational detail deferred to a later fetch if
  needed for the agent.

## 5. End-to-end pipeline (extracted)

1. Define the exact customer segment + benefit; draft PR (≤1p).
2. Write FAQ: external customer questions + internal build/risk/economics.
3. Iterate drafts with small-group feedback; fill research holes.
4. Silent-read narrative review; debate page-by-page; revise.
5. Classify reversibility: two-way doors move fast, one-way doors slow.
6. Executive reviews until the mechanism (not the pitch) convinces.
7. Build to the spec the FAQ promised; operate via input metrics.

## 6. Transferable invariants contributed (→ INVARIANTS.md)

- **A1 Customer-backwards spec:** write the launch announcement and the
  hard questions before the system; segment precision is a gate, not
  decoration.
- **A2 Brevity forcing function:** hard page limits on the decision
  document (appendices carry depth) force the important decisions to
  surface instead of hiding in volume.
- **A3 Silent-read narrative review:** decisions happen in structured
  prose debate — truth-seeking, page-by-page — not slide theater.
- **A4 Mechanisms over intentions:** encode successful behavior as
  repeatable mechanisms (templates, meetings, gates) that survive
  personnel rotation.
- **A5 Reversibility classification:** label each decision one-way or
  two-way door; spend deliberation proportional to irreversibility.

*Unverified this pass: Bar Raiser mechanics detail, Input Metrics
operating detail, single-threaded leadership mechanics (nav-confirmed
concepts only).*
