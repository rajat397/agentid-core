# Airbnb — how they approach product development and design

*Deep dive #10 of 10 (final) — see COMPANIES.md. Sources fetched
2026-12-12 via search excerpts from primary Airbnb design posts
(medium.com/airbnb-design "The Way We Build", 2016; Karri Saarinen
"Creating the Airbnb Design System", 2016; First Round Review design-
chief dispatch, 2016). Direct fetch of medium post not attempted this
pass; excerpts are from the primary posts as indexed.*

## 1. EPD fusion: design is not a downstream service

Airbnb's structural move: engineering, product, and design (EPD) are
fused from inception. Leads in the three functions are peers reporting
to a founder; every project recreates the triad with co-equal designated
leads working from day one to launch. The stated mechanism: "Three
elements define a product: the business, the code and the pixels. Give
each a voice in all product decisions." Practical consequence cited:
design-led refinements (e.g. Smart Pricing's animated calculation
state) measurably improved user understanding and fed research back into
the feature — impossible when design enters after engineering plans.

## 2. A better way to build: invest in how you build

Airbnb's 2016 design-language relaunch states the premise as doctrine:
"you can't innovate on products without first innovating the way you
build them" — borrowed from industrial design/architecture. The gap
between designers and engineers (cadence mismatch, communication tax,
incohesive output) is treated as a tooling + systems problem, not a
people problem. Investment therefore goes to internal tools, shared
systems, and open-sourcing learnings.

## 3. DLS: one language, defined once in design *and* code

The Design Language System (DLS) is the mechanism:

- **Shared vocabulary at scale:** components defined by shared
  principles/patterns (Unified, Universal, Iconic, Conversational) so
  design, engineering, and other disciplines iterate in one language;
  communication cost drops as team count grows.
- **Components as living elements, not atoms:** each component has
  function + personality + required/optional parts defined *in both*
  the design document and code; same name and core behavior across
  iOS/Android/web; evolve independently without breaking consumers.
  Saarinen's rationale: atom-based systems invite divergent molecules;
  component-as-governed-element keeps coherence maintainable.
- **Speed evidence:** with a shared component library, a team produced
  ~50 screens in hours for a last-minute prototype; reviews shift from
  padding/colors to concepts/experiences; features ship across platforms
  near-simultaneously because view code is largely shared.
- **Neglect is the existential threat:** "The biggest existential threat
  to any system is neglect" — hence sustained investment in the tooling
  ecosystem around the system (component browser, Airshots permutation
  previews, integrations in designers' daily tools), not just the
  components themselves.
- **Code as a design tool:** assets carry logic+data, not just layout —
  reducing design specs/redlines and the steps between vision and
  reality. One-off solutions are sometimes necessary but accrue design
  debt explicitly tracked against the shared foundation.

## 4. End-to-end pipeline (extracted)

1. Fuse EPD leads at inception; co-own problem definition.
2. Audit existing surface; breakage points become the work list.
3. Define shared language/components first (foundation before features).
4. Build components once — named identically across platforms, in design
   assets and code simultaneously.
5. Invest in the tooling around the system (browsers, previews,
   integrations); treat neglect as the top risk.
6. Review concepts/experiences, not pixels — system carries coherence.

## 5. Transferable invariants contributed (→ INVARIANTS.md)

- **AB1 Fuse disciplines at inception (AB1).** Product, design, and
  engineering leads co-own from problem definition; design is never a
  downstream service.
- **AB2 Shared language before scale (AB2).** A common vocabulary/
  component system is built *before* the team count makes divergence
  unaffordable; one-offs accrue tracked debt.
- **AB3 Components as living system (AB3).** Define once (design + code,
  same name everywhere), evolve independently, govern by required/
  optional contracts.
- **AB4 Tool the gaps (AB4).** Invest in internal tooling that closes
  cross-discipline friction; neglect, not opposition, kills systems.
- **AB5 Code as design medium (AB5).** When assets carry logic+data,
  handoff specs shrink; vision-to-reality steps compress.

*Second pass (2026-12-12): Saarinen DLS post full-text fetched —
living-organism and one-off-debt passages verified verbatim.
Unverified: current (post-2020) DLS/EPD state; engineering-process
specifics beyond design-series posts.*
