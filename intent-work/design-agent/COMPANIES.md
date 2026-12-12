# Design-agent research — company list (10 orgs)

*Step 1 of the pipeline: list → per-company deep dives (`companies/NN-slug.md`)
→ transferable invariants (`INVARIANTS.md`) → design agent. Every step's
output is a doc; each next step builds on the previous docs. Selection
criteria: top-1% engineering culture with a *public, mineable* record of
how they approach product development and design (not just tech), spanning
hyperscalers (process depth) and AI labs/startups (speed + research-to-
product practice). Order below is execution order: deepest public design
corpus first.*

| # | Org | Why it's on the list | Flagship sources to mine | What we're extracting |
|---|---|---|---|---|
| 1 | **Google** | Origin of the modern design-doc culture; public eng-practices + SRE canon | industrialempathy.com "Design Docs at Google" (Malte Ubl); google.github.io/eng-practices; sre.google SRE Book (SLOs, embracing risk, simplicity, toil, release engineering) | Design-doc anatomy/functions, review culture, error-budget governance, simplicity |
| 2 | Amazon | Working-backwards PR/FAQ + 6-pager narrative discipline | aboutamazon.com culture posts; workingbackwards.com PR/FAQ process; Builder's Library titles | Customer-first specs, narrative forcing functions, review mechanics |
| 3 | Meta | RFC/design-review at scale; engineering blog depth | metasource/engineering.fb.com posts; Meta open-source practices | Design review at scale, experimentation culture |
| 4 | Netflix | Resilience + culture-of-freedom operating system | netflixtechblog.com (gateway principles, chaos/failure design); culture deck analyses | Failure-first design, context-over-control, single-purpose services |
| 5 | Stripe | Writing culture as leverage; API/design-first product engineering | Pragmatic Engineer Stripe culture series; Trailhead/Dave Nunez write-up; Stripe API design docs | Writing-as-record, API design discipline, docs-first DX |
| 6 | Anthropic | AI-native: research→product→governance loop | anthropic.com/engineering (e.g. Messages API Rust migration: shadowing, verification loops, privacy-by-shape diffing); Responsible Scaling Policy | Eval/shadow verification loops, responsible scaling as design input |
| 7 | OpenAI | AI-native product+research integration at consumer scale | openai.com engineering/product posts; API design practices | Research-to-product velocity with safety gates |
| 8 | DeepMind | Research engineering rigor (papers → systems) | deepmind.google research publications + blog; AlphaFold/Star legal? (no—technical reports) | Research-grade rigor applied to production systems |
| 9 | Cloudflare | Extreme-depth public engineering postmortems/designs | blog.cloudflare.com deep technical posts (protocol/design retrospectives) | Failure analysis transparency, protocol-level design depth |
| 10 | Airbnb | Design-led product culture; design systems as product practice | airbnb.tech / engineering blog; design-system (DLS) write-ups | Design as operating system, systems thinking in product orgs |

Selection notes:

- **Balance:** 5 hyperscalers/platforms (Google, Amazon, Meta, Netflix,
  Stripe) for process depth; 3 AI labs (Anthropic, OpenAI, DeepMind) for
  research-to-product practice; Cloudflare + Airbnb for deep technical
  writing and design-led culture respectively.
- **Exclusions (deliberate):** Apple/Microsoft (thinner public engineering
  writing on process); startups without a public design corpus at the
  needed depth (mining would be speculation — violates evidence rules).
  Candidates if a slot frees: Shopify (dev-docs/product engineering),
  Databricks (engineering blog depth), Uber (Scalability/engineering
  blog), LinkedIn (engineering blog on design docs).
- **Evidence rule per company:** primary sources only where reachable
  (company blogs/books/docs fetched directly); secondary summaries are
  labeled as such in each deep dive. Unfetchable claims are marked
  unverified, never filled from memory.

Pipeline status: #1 Google done; #2 Amazon done; #3 Meta done; #4 Netflix done; #5 Stripe done; #6 Anthropic done (`companies/06-anthropic.md`); #7–#10 queued
one at a time. INVARIANTS.md seeds from DESIGN-PRACTICES.md (prior round)
+ Google, and is revised after each company.
