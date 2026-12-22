# The Authority Broker category: deeper working doc

**Status:** working strategy, v0.1, 2026-12-22. Companion to `MANIFESTO.md`.
**Decision owner:** founder. **Decision:** go to market externally as the authority broker; build the category through education content. Recorded in `docs/agentid-from-first-principles.md` §10.
**Rule:** every claim here is either sourced in the agentid docs or labelled as a bet. No customer or market claim is invented.

---

## 1. Why this category exists

The root cause (full derivation in `docs/agentid-from-first-principles.md` §4): the unit of accountability is the account, while the unit of harm is the action. An agent's authority is whatever its credential can reach, not what its principal intended, and the decision connecting the two is neither enforced outside the agent nor provable after the fact.

Three layers follow from that root:

1. **Ambient authority.** Intent lives in a prompt, authority in a token.
2. **In-domain enforcement.** A check inside the agent shares the agent's authority and can be bypassed by it.
3. **Self-attested evidence.** Logs produced by the actor are testimony, not proof.

The category is the name for the thing that addresses all three at once. That is why "gateway", "observability" or "IAM" each only describe a third of it.

## 2. The buyer and the comparison sets

The same product can be filed five ways. The row determines the champion, the budget and the price ceiling.

| Position | Comparison set | Buyer / budget | Price ceiling | What beats us there |
|---|---|---|---|---|
| MCP gateway / proxy | Many cheap gateways | Platform engineering | Dev-tool pricing | Commodity routing, already installed |
| Observability / evidence | SIEM, logs | Compliance / observability | Low; a log feature | Sticky incumbents, cheap storage |
| IAM / agent identity | Okta, Auth0, cloud IAM | Security + CISO | High, slow sales | Procurement gravity, existing trust |
| Guardrails / hooks | Harness hooks, policy engines | Individual developers | Free to cheap | Built in, zero install |
| **Authority broker** | Nothing yet; we educate | Security / platform, founder-led | High, plus education cost | "Why do you exist?" |

The category bet is that the fifth row wins the narrative while the first four remain the objections in every conversation. The manifesto's job is to make the fifth row feel inevitable, not to deny the other four.

**What is NOT known:** which row actually opens the wallet first. The cheapest test is ten conversations, recording the words the buyer uses. Do not confuse the category we want with the budget that exists.

## 3. The moat

The word is not the moat. Category leadership becomes a moat only through mechanisms that compound:

| Mechanism | What it looks like | Strength today | Why it could hold |
|---|---|---|---|
| Must-have checklist | Published definition of what counts as a broker | Not published | Buyers compare vendors against your list |
| Reference implementation | Open core plus public verifier | Exists, narrow coverage | The thing others are checked against |
| Conformance surface | Tests or badge for "is it really a broker" | Not built | Standards-like position |
| Integration packs | Harness adapters, mandate packs | Nine adapters | Boring accumulation a newcomer must repeat |
| Vocabulary in RFPs / job posts | Buyers ask for "authority broker" | None | A category that names its budget line |
| Community of implementers | Others implement the format | None | Turns a category of one into a standard |

The honest read: only the first two have any mass today. The moat thesis is a bet that the format spreads, and it only works if the format is open enough that others can implement it while agentid stays the reference and the verifier. That is the same trade as open core: give away lock-in, keep the trust position.

**What kills the moat:** an incumbent using the term for a dashboard, or the category staying a category of one until buyers discount it.

## 4. The education engine

One founder cannot do category education at scale by talking. The video engine is how the education scales, and it doubles as proof because every episode shows a working artifact.

### 4.1 Each video is an argument

1. **Hook:** a real incident or a concrete loss, not "AI is dangerous".
2. **Principle:** exactly one mechanism, derived rather than asserted.
3. **Demo:** the mechanism made visible with a working artifact.
4. **Name:** the category, once, at the end. Never before the pain is understood.
5. **Ask:** try it, verify it, follow.

Feynman discipline: explain to a smart non-expert, use numbers with denominators, define jargon only when it earns its place, and say what you do not know. First-principles discipline: state the invariant, derive the consequence, do not cite the product.

### 4.2 Eight-episode arc

Problem first, category last.

1. *Your agent's token is not permission.* Ambient authority: possession permits everything reachable.
2. *The guard is inside the vault.* Trust domains: hooks run as the agent and can be disabled.
3. *Who signed this log?* Self-attested evidence versus an offline-verifiable bundle.
4. *$2,000 became $6,000.* Attenuation across delegation hops.
5. *The confused deputy.* Prompt injection is an authorization attack, not a prompt problem.
6. *Deny first, prove second.* The two outcomes of one decision.
7. *What an auditor actually needs.* Change evidence that survives the vendor.
8. *Meet the authority broker.* The category, after the pain.

### 4.3 Production, dogfooded

- `agenttape` records browser and terminal workflows with narration sourced from the product's own data, and emits a re-checkable manifest.
- `landfall` covers the desktop / computer-use segments.
- Build a small repo of episode scripts (action JSON plus narration), one per episode, and record them with our own agents. That is a repeatable factory, and "my agents make my education videos" is itself a post worth making.

### 4.4 Distribution and measurement on X

- Native video, 60–120 seconds, hook in the first two seconds.
- Thread after the video: derive the principle, link the repo or verifier.
- Weekly cadence for eight weeks.
- Measure conversations with people who run agents in production, saves, repo traffic and inbound DMs. Not likes, not impressions.
- Security buyers also read LinkedIn; cross-posting the text costs one extra step.

## 5. Conditions and failure modes

- **Educating before the pain is felt.** Every episode starts from an incident or a concrete loss.
- **Claims outrunning the proof surface.** The category says "broker" while the product covers routed paths. Every artifact states the edge in the same breath.
- **Developer applause instead of buyer conversations.** Judge episodes by who replies.
- **Content eating the first live guarded path.** Time-box it; publish only what the product can back.
- **Category of one.** Publish the checklist as something others can implement, and court implementers once the name is worth joining.
- **The word becomes a slogan.** If the manifesto cannot pass the two-question test on our own product, it is marketing.

## 6. Open questions

- Which buyer opens the wallet first: security, platform or compliance?
- Does prevention or evidence start the purchase?
- Will incumbents adopt the term, ignore it, or reframe it?
- Can one vendor establish a category, or does it require at least a second implementer?
- Does X produce buyer conversations, or only developer attention?
- How much of the category can the product honestly claim while enforcement is routed-path only?

## 7. Decision log

- **2026-12-22:** category chosen as the external position (overrides the earlier "keep it internal" recommendation). Education engine chosen as the distribution mechanism. Moat framed as checklist + reference implementation + conformance + packs, not the name.

## 8. Next artifacts

1. Episode 1 production script: shot list, narration, and the `agenttape` action script for the demo.
2. The conformance checklist as a testable list (six must-haves, pass/fail).
3. The measurement sheet: per-episode conversations, saves, repo traffic, inbound.
4. A public "what is an authority broker" page section once the manifesto passes review.
