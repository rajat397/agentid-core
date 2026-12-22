# agentid from first principles

**Status:** working analysis, 2026-12-22. Not externally shared without explicit consent.
**Question:** what is the root cause of the problem agentid solves, and does positioning really matter?
**Method:** the first-principles loop (frame, assumption ledger, decompose, interrogate, reconstruct), using `decompose.md` and `question.md` from the first-principles reference set.
**Sources:** agentid-core (`README.md`, `PRODUCT.md`, `docs/architecture/`, `docs/pitch/DECK.md`, `LIMITATIONS.md`), the founder Q&A transcript (`agent-identity/intent-work/agentid-founder-qa/transcript.md`), and the founder memo.

**Short answer:** the root cause is that the unit of accountability is the account while the unit of harm is the action, and positioning matters, but as a multiplier on evidence, not a substitute for it.

---

## 1. Frame

The question arrives pre-assembled. "What is the root cause" could mean the technical root, the market root, or the narrative root. Here it means: a root statement that *generates* the product's shape. "Does positioning matter" means: should effort go into it now, and what position should be held?

Solved looks like: a root statement I can build from, a positioning decision with a test, and the load-bearing unknowns named.

## 2. Assumption ledger

| | Item | Source / consequence if wrong |
|---|---|---|
| KNOWN | Agents hold standing bearer credentials; possession permits every reachable action | agentid docs; structural property of bearer tokens |
| KNOWN | In-agent controls share the agent's authority and can be disabled | Claude Code `disableAllHooks`; managed-settings precedence (founder Q&A R10) |
| KNOWN | Logs are vendor-held, mutable, and record the account, not the authority | founder Q&A R9; SOC 2 CC8.1 expects change evidence |
| KNOWN | MCP (Anthropic, Nov 2024) standardised the tool boundary | agentid docs |
| KNOWN | Today agentid enforces on routed MCP paths only; revocation is partial; mandate authoring is fragmented | `LIMITATIONS.md` |
| ASSUMED | Buyers pay for prevention plus portable evidence rather than incumbents' controls | If wrong: the wedge, the pricing and the raise are wrong |
| ASSUMED | The credential boundary is the right enforcement point (vs sandbox, kernel, network egress) | If wrong: the product is misplaced |
| ASSUMED | Offline verifiability is valued by buyers, not only by engineers | If wrong: evidence is a feature, not a product |
| UNKNOWN | Who the buyer is (security, platform, compliance) and whether an incident is required to sell | Cheapest test: the next 10 design-partner conversations |

## 3. Decompose

One-line need: *someone wants to let a general-purpose software agent act in the real world without being able to predict or undo what it does, because the agent's only boundary today is a credential.*

The irreducible parts for this problem:

- **Object changed:** an external effect (money, production state, data, privilege, reputation). Irreversibility is the constraint that matters.
- **Actors:** principal, agent (decider and executor), downstream tool, approver, auditor. The agent collapses two roles: it decides *and* executes.
- **Constraints:** the agent is influenceable by untrusted input (prompt injection); credentials are bearer objects; approvals happen in human-speed channels; evidence must outlive the vendor.
- **Success measure:** no unapproved consequential effect, and every decision re-derivable later by someone who trusts neither the agent nor the vendor.

Deliberately not going deeper: the psychology of why teams tolerate risk, and the model-level causes of bad agent decisions. Those are different problems.

## 4. Root cause

From the bottom up, asking why until the answer becomes an architectural fact:

- Why can an agent do what its principal never approved? It holds a credential that permits it.
- Why does it hold one? Tools authenticate by credential and the agent must call them.
- Why is the credential broad and standing? Credentials were designed per account or service, not per action; minting per action is operationally difficult.
- Why was account-level identity ever enough? Because until agents, actor and accountable principal were close: a human, or a single-purpose service whose scope matched its job.
- Why does that break now? The agent is a general decision-maker acting for a principal across many systems at machine speed, and it is itself steerable by the data it reads.
- **Root:** the accountability unit is the account; the harm unit is the action.

One sentence: **an agent's authority is whatever its credential can reach, not what its principal intended, and the decision that would connect the two is neither enforced outside the agent nor provable after the fact.**

The root has three layers, which are one root seen at three depths:

1. **Ambient authority.** Intent lives in a prompt, authority lives in a token. Nothing binds them per action.
2. **In-domain enforcement.** Any check running inside the agent's process shares its authority; a compromised or injected agent can bypass its own gate. This is the classic *confused deputy*: the agent wields the principal's power while being steered by input the principal never authorised. Prompt injection is the confused-deputy attack; the fix is an authorisation check at the resource, using the principal's authority, not a better prompt.
3. **Self-attested evidence.** The record is produced by the party whose behaviour is in question. That is testimony, not proof.

The most generative form of the root: software has identity (who), permissions (what) and logs (what happened), but no first-class object for **the decision** (who allowed what, for this exact action, under which policy, provable later). The mandate is the policy input, the envelope is the action, the receipt is the decision record.

## 5. Interrogate

**Steelman of the opposite view ("this is just IAM / model safety"):** every company already has SSO, secrets management, scoped cloud roles and audit logs. Agents are another workload. Platform vendors will ship agent identity and short-lived tokens, and better models will reduce bad behaviour. Another layer is friction.

**Why it survives only partially:** the "who" and "which token" parts are being solved by incumbents. What a vendor console structurally cannot provide is a decision record that verifies offline across harnesses and outlives the vendor; what a model improvement cannot provide is an external bound on an irreversible action. The surviving ground is narrow: *external enforcement plus portable, independently verifiable decision evidence*.

**Falsifiers for the root:** most agent harm comes from model mistakes that better models fix; agents never hold consequential credentials; in-agent hooks are sufficient; auditors already accept vendor logs. Each is testable, and current evidence points the other way.

## 6. What the root implies the product must be

If authority is not possession, then *checking* the credential is a patch and *brokering* it is the fix. A gate the agent can route around is advisory on that path. The ideal: the agent holds no standing credential, the broker holds it, and acting requires passing the decision point. That is the difference between a **gate** and a **broker**.

Where agentid stands: a real gate with real proof on routed paths, and an architecture (mandate, envelope, external PEP, receipt, offline verify) that matches the root. It is not yet a broker in the full sense: unwired paths are uncovered and revocation is partial. The honest position today is "one guarded path with offline proof", not "authority broker for all agent actions".

## 7. Positioning: does it really matter?

A position is not a slogan. It is the claim that tells the buyer (a) which category to file you in, (b) what to compare you with, (c) which budget and champion to route you to, and (d) what proof to demand. It matters to exactly the extent those four are ambiguous.

For agentid they are maximally ambiguous. The same product can be filed as:

| Position | Comparison set | Buyer / budget | Price ceiling |
|---|---|---|---|
| MCP gateway / proxy | Many cheap gateways | Platform engineering | Dev-tool pricing |
| Observability / evidence | SIEM, logs | Compliance / observability | Low; a log feature |
| IAM / agent identity | Okta, Auth0, cloud IAM | Security + CISO | High, slow sales |
| Guardrails / hooks | Claude Code hooks, policy engines | Individual developers | Free to cheap |
| **Authority broker** (new category) | Nothing; you educate | Security / platform, founder-led | High, plus education cost |

That table is why positioning matters: the identical code is a $2k/month developer tool or a $50k/year security platform depending on the row. It is a price-ceiling and sales-motion decision, not branding.

Two first-principles qualifications:

- **It is a multiplier, not a term.** With zero live guarded paths no position converts; with one, the right position accelerates. Over-investing now is procrastination dressed as strategy.
- **For a trust product, positioning is enacted, not asserted.** A buyer cannot take "provable" on faith; they must verify. The open verifier, reproducible quickstart and offline bundle *are* the positioning. Words that outrun the proof surface destroy trust instead of building it.

**Strongest alternative I would reject:** "authority broker" as the external category right now. Architecturally true, but it asks a buyer to learn a category before feeling their pain. The outcome line on the page, "Stop the agent action you never approved. Prove everything you did.", lands in the buyer's existing words and carries prevention (primary) plus evidence (proof). Keep the category inside the deck and the long-term narrative; sell the incident.

**What I would hold now:** outcome line externally; internally "the decision is the unit, enforcement is external, evidence is portable"; and test which sentence makes the next 10 teams name a path and an owner. If they say "we already have hooks/CI", you are in the guardrail row, and the answer is the boundary fact (hooks run as the agent and are disableable) plus portable proof. If they say "is this IAM", you are in the IAM row, and the answer is per-action binding plus offline evidence.

## 8. What this does not establish

- Which buyer opens the wallet first (security, platform, compliance). Test: 10 conversations, record their words.
- Whether prevention or evidence is the entry purchase. Test: offer both framings, see which gets a follow-up question.
- Whether the gate can become a broker before an incumbent makes agent identity table stakes.
- Whether timing, relocation or funding change the answer. Outside this question.

## 9. Acceptance ledger for this analysis

| Requested item | Status |
|---|---|
| First-principles breakdown of the root cause | done - layered causal chain plus one-sentence root (§4) |
| Positioning analysis | done - five candidate positions with comparison sets and price ceilings (§7) |
| "Does it really matter" answered | done - yes, as a multiplier; bounded effort recommended (§7) |
| Go deep | done - assumption ledger, steelman, falsifiers and unknowns included |

## 10. Founder decision (2026-12-22)

Decision: go to market externally as the **authority broker**, and build the category through first-principles / Feynman-style education videos produced with `landfall` and `agenttape`, distributed on X. This overrides the §7 recommendation to keep the category internal until guarded paths exist.

Why the bet can work: a category is won by defining the problem and the must-have checklist, publishing a reference implementation and conformance surface, and repeating the proof until buyers use the name. The moat is standard-setting plus conformance plus integration packs, not the word itself.

Conditions that must hold: (1) each video attaches the category to an already-felt pain (incident, audit, over-broad token) before naming it; (2) the product never claims more than the proof surface; (3) content produces buyer conversations, not only developer applause; (4) category education does not consume the time needed for one live guarded path. Open: whether incumbents adopt or reframe the term, and whether one vendor can establish a category alone.

Category definition: `docs/authority-broker/MANIFESTO.md`. Strategy, moat and education engine: `docs/authority-broker/CATEGORY.md`.

