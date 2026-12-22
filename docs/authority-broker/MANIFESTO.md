# The Authority Broker

**Status:** category manifesto, v0.1, 2026-12-22. Founder decision recorded in `docs/agentid-from-first-principles.md` §10.

## The problem

Every agent that can act holds a credential. A credential is a bearer capability: whoever holds it can use it, for everything it reaches. The agent decides and executes with that same object. That is **ambient authority**, and it explains the two failures that keep happening:

- an agent takes an action nobody approved;
- afterwards, nobody can independently prove who authorized it.

Logs do not fix this. They are written by the system whose behaviour is in question, they are mutable, and they record which account ran a job, not what the agent was allowed to do, for whom, under whose approval.

## The category

> **Authority broker:** the control point between an AI agent and the systems it can affect. It holds the credentials, decides per action against a signed mandate, binds human approval to the exact action, and leaves portable evidence that verifies offline.

The broker is not a component the agent consults. It is the boundary the agent cannot go around.

## The old way and the new way

| Old way | New way |
|---|---|
| One broad, standing token per agent | Scoped, expiring authority per action |
| The agent's own guardrails | Enforcement outside the agent's trust domain |
| A human approves a description | Approval bound to the action's digest |
| Vendor logs after the fact | Signed receipts a third party verifies offline |
| "Which account ran it?" | "Who authorized this, for what, and can you prove it?" |

## The six must-haves

1. **Credential custody.** The downstream credential never enters the agent process.
2. **External enforcement.** The decision point runs outside the agent's trust domain, so a compromised or prompt-injected agent cannot disable it.
3. **Per-action mandate.** Signed, scoped, expiring authority; delegation only narrows.
4. **Bound approval.** Human consent tied to the exact action, not to a chat message or a command string.
5. **Portable evidence.** Signed, hash-chained receipts that verify offline, without trusting the vendor or the operator.
6. **Fail-closed defaults.** An unknown consequential capability gets an approval or a denial, never silent permission.

## The three anti-patterns

1. **The in-agent gate.** A hook or policy check that runs as the agent. It shares the authority it is supposed to bound, and it can be bypassed, disabled or rewritten by the thing it watches.
2. **The post-hoc log.** A record produced by the actor, stored by the vendor, trusted on faith. Useful for forensics, not for prevention or proof.
3. **The broad token with a policy file.** Policy without custody, and without binding to the exact action, is advice. The credential still permits everything.

## What it is not

Not a gateway or LLM proxy (those route; a broker decides). Not an observability tool (traces describe; a broker authorizes and proves). Not IAM (identity says who; a broker says what this action may do). Not a guardrail (guardrails shape the agent; a broker bounds it from outside). Not another agent.

## The test

Two questions decide whether something is an authority broker:

1. **Can the agent reach the effect without passing the decision point?** If yes, it is advisory on that path.
2. **Can a third party verify a decision without trusting the operator or the vendor?** If no, it is a log, not proof.

## The long view

Every consequential agent action should have an owner and a proof. Authority deserves to be a first-class object the way identity became one: defined once, enforced centrally, verified independently, and portable across the tools and vendors an agent touches.

The category is bigger than one product. It is the layer agent systems will be expected to have.

---

*Reference implementation: [agentid](https://github.com/rajat397/agentid-core), Apache-2.0.*
