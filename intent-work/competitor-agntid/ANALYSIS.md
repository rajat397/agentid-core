# AgntID.ai — reference-asset teardown (corrected 2027-01-02)

CORRECTION: AgntID is the founder's own ChatGPT-built product page, NOT a competitor. Earlier competitor framing in this file was wrong and is superseded by this section. The reusable value is primarily presentation architecture: comparison pages, clean section rhythm, formula compression, architecture diagrams, interactive demo patterns, readiness assessment, glossary/FAQ depth, and a calm infra-lab visual system.

Source: live site fetch (home, /product, /compare/agntid-vs-iam, /resources/agntid-in-action, /tools/agent-access-readiness, /about, /faq). Analysis only.

## What it is
Founder-owned pre-launch product site for "Runtime Access Control for AI Agents": customer-hosted MCP proxy, per-tool-call policy evaluation, scoped/ephemeral credential derivation (pass-through or AgntID-issued), optional intent evaluation via SDK shim, audit logging, policy simulation (LLM scenario sim + MCP Inspector), visual + Rego authoring. GTM: Request Access gate. The site distinguishes deterministic policy from optional intent awareness and repeatedly bounds demo claims.

## Presentation patterns worth preserving/adapting
1. Comparison factory with fair category framing.
2. Formula compression: "Intent + Policy → Access Decision".
3. Interactive before/after demo with synthetic-data disclaimer.
4. Readiness assessment with local persistence and no server upload by default.
5. Breach-analysis / incident education cadence.
6. Glossary and deep FAQ.
7. Architecture split: hosted control plane vs customer-hosted runtime.
8. Seven-principles narrative compression.

## Product-claim caution
AgntID copy describes broader platform capabilities than AgentID currently ships (visual/Rego authoring, hosted control plane, intent engine, MCP auto-discovery, design partners). Those must not be copied into AgentID claims unless separately implemented and verified. Presentation patterns can transfer; unverified product assertions cannot.

## Best parts worth adopting as repeatable workflows (2027-01-02, founder approved all)
1. **Category borrowing over category creation.** "Runtime Access Control" files into existing IAM/PAM budget language; compare pages (vs IAM/NHI/IGA/PAM/Peers) capture existing search demand. Our "authority broker" educates a new category (higher cost). ADOPT: programmatic compare-page factory from claims register — agentid vs IAM / vs generic policy engines (OPA/Cedar) / vs DIY hooks / vs vault-with-key-handoff. Their fairness pattern (credit alternatives' real strengths, then boundary gap) is the credibility mechanic to copy.
2. **Formula compression.** "Intent + Policy → Access Decision" one-line visual. Ours exists but never compressed. ADOPT: hero formula strip "Signed mandate + action → decision + receipt" (topology strip under hero sub).
3. **Free-tool lead magnet.** MCP Tool Scan + Agent Access Readiness quiz. ADOPT (honesty-upgraded): (a) client-side settings-secret scan — paste settings.local.json/.env text, scan runs 100% locally, nothing uploaded, findings show custody problem; (b) hosted receipt verifier page (verify pasted bundle client-side, ES256 legs). Both match our proof-first edge vs their gated scan.
4. **Breach-analysis cadence.** Their recurring incident→boundary content. ADOPT: S5 card template as recurring publishing workflow (primary read → denominator → boundary absent → unknowns), drop-if-unverified rule already in spec.
5. **Glossary.** Vocabulary ownership page (mandate/broker/receipt/cage/session lease…). ADOPT: /glossary static page from manifesto six must-haves + claims register definitions.
6. **Simulation as product surface.** "Same engine, no mock logic" testing story (LLM scenario sim + MCP Inspector). We have shadow/simulate machinery — surface as "test before enforce" beat honestly (shadow caveat travels).

## Reject / do not copy
- Request Access gate + form: our open verify-first ladder is stronger trust for pre-customer stage.
- Optional "intent awareness" evaluation blurring deterministic vs inferred intent: our clean line (no model judges intent; signed mandate decides) is a differentiator — sharpen, don't blur.
- Seven-principles listicle / feature inventory: our proof-first page already beats it.
- Cloud control plane + customer runtime split: implies hosted product we don't ship; don't mimic architecture claims.
- Homepage assertion-without-artifact: their diagram/claims carry no verifiable receipt/demo. Keep ours proof-first.

## Positioning read
Their frame (access control, infra-owned, developer-light, BYO-MCP, extends IAM) targets platform/security budget owners with familiar words. Our frame (authority broker) is sharper on custody+proof but needs education. Repeatable lesson: page-facing headline borrows funded category words; proof section teaches the new category. Falsifier for our current frame stands from VC review (5-lead paraphrase test).

## Workflow upgrades adopted into process (this teardown)
- Competitor watch: re-fetch agntid.ai on each polish cycle; log changes here.
- Compare-template + breach-template + free-tool patterns added to storyteller/polisher briefs via this file (parent-enforced until sections exist).
