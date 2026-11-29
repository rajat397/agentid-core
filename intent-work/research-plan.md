# Research plan — agentid-core landing page

Goal: a stunning, technically credible startup landing page built from the repo's existing UI/UX surface, without inventing product claims or breaking the Pages capture pipeline.

## Limiting factors (hypotheses, tested below)
- LF1: no committed design direction / DESIGN.md — CSS is an accumulating set of ad-hoc values, so craft cannot compound.
- LF2: hero and sections have no deliberate "dealt moment"; visual hierarchy is flat terminal-card layout.
- LF3: verification is grep-based CSS guards, not rendered-browser evidence.
- LF4: generated CLI captures are build-only; any redesign must preserve markers and regeneration.

| ID | Question | Derived keywords | Status |
|---|---|---|---|
| R1 | What is the complete UI/UX surface and deploy path? | playground, Vite, Pages, capture markers, UX regression guards | in progress |
| R2 | What product truth and audience must the page serve? | agent authorization, auditor, standards reviewer, threat model, offline verification | pending |
| R3 | Which design direction fits an agent-identity security startup? | technical infrastructure, dark mode, mono/sans pairing, restrained motion, bento, evidence-led | pending |
| R4 | What interaction/a11y gaps exist today? | focus-visible, reduced motion, reflow, contrast, keyboard tabs, live regions | pending |
| R5 | What browser verification is available locally? | headless Chrome, impeccable detect, Playwright, axe | pending |
| R6 | What IA and "dealt moments" raise the page without new claims? | hero, product proof, call-to-action, scroll choreography, one system | pending |
| R7 | What hard constraints bound the redesign? | no external Go modules, no new deps, generated captures, existing URLs | pending |
