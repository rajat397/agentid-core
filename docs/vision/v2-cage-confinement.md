# Ideal-state vision v2 — the cage: confinement by construction

Status: **vision, not built.** This doc defines what "complete"
means so the next build phase can be scoped against it. Current
shipped product (MCP gate + broker + receipts) is layer 0–2 below;
the cage is layers 3–4. Nothing here is claimed as shipped.
Supersedes: `v1-ideal-state-scope.md` (protection-boundary scope).

## Decisions (operator, 2026-12-27)

Approved defaults from the v2 discussion:

1. **Exec strictness: binary allowlist-only** for the gated shell
   service (classified-allow is future work, not Phase 1).
2. **Network default: deny-all except the gate socket.**
3. **Platform/surface scope (amended by operator):** one
   *universal agent surface* — the cage contract (supervisor +
   gate socket speaking MCP/exec/HTTP-proxy) must cover multiple
   agent types and hosts through the same surface: local CLI
   agents, CI runners, and embedded/IDE agents plug into the same
   confinement + gate contract. **Not** a custom adapter per
   product/agent type. Linux is the Phase-1 implementation proof;
   macOS/Windows follow behind the same surface contract.
4. **Form factor: `agentid cage` binary first** (CLI agents incl.
   CI jobs wrapping an agent command); embedded library form
   follows behind the same socket contract, not before it.

## Root problem (first principles)

An agent is an untrusted, prompt-injectable program that must do
useful work with real capabilities. The security question is **not**
"will the model behave?" — it won't always. It is:

> **What is the maximum harm this process can cause even if the
> model, the prompt, and every policy decision are wrong?**

A policy checkpoint on one road (MCP) answers a different question:
"was this routed call approved?" The cage answers the root one:
"the process physically cannot reach beyond its mandate."

## Invariants (any implementation must preserve all)

- **C1 Capability ≤ authority.** Whatever the agent can physically
  do (read, write, exec, connect, spend) is a subset of what its
  mandate grants. Excess capability must not exist, not merely be
  discouraged.
- **C2 No ambient secrets.** The agent process starts with zero
  credentials in env, files, or metadata endpoints. Credentials exist
  only behind the gate/broker and are injected per approved call.
- **C3 Every effect crosses the gate.** Tool calls, shell commands,
  HTTP egress, filesystem writes outside the workspace: all either
  go through the gate or are physically impossible inside the cage.
- **C4 Denials are evidence.** A blocked effect (by policy, kernel,
  or network) produces a record an auditor can verify offline —
  including cage-level denials, not only gate denials.
- **C5 Worst case is bounded by construction.** Prompt injection at
  its worst misuses in-cage capabilities within mandate scope; it
  cannot escalate to host, cloud account, or network reach the
  mandate never granted.
- **C6 Useful work still completes.** Confinement that makes the
  agent useless gets routed around (I6). Every layer ships with a
  task-completion falsifier, not only escape falsifiers.

## Layer model

| Layer | Mechanism | Today |
|---|---|---|
| L0 Identity/authority | Signed mandates, delegation chain, budgets, expiry | shipped |
| L1 Decision | Deterministic per-call checks at MCP boundary | shipped |
| L2 Credential mediation | Brokered, bound, exchanged leases; agent never holds raw secret *for routed tools* | shipped (routed only) |
| L3 Process confinement | Supervisor launches agent with scrubbed env, filesystem jail, no ambient network, landlock/seccomp limits | **new (the cage)** |
| L4 Universal effect surfaces | Shell exec service, HTTP egress proxy, filesystem policy — all gated, not just MCP | **new** |
| L5 Evidence | Receipts for allowed *and* denied effects, incl. cage denials | shipped for gate; cage denials new |

## What the cage is (components)

1. **`agentid cage run`** — supervisor that launches the agent
   command (Claude Code, Codex, custom agent) inside confinement:
   private mount namespace (read-only root, writable workspace
   jail, sensitive paths absent), private network namespace or
   egress firewall (only the gate socket reachable), scrubbed
   environment (no cloud/CI/VCS credentials), landlock/seccomp
   limits, process-tree kill switch.
2. **Gate socket** — the agent's only outward channel: MCP proxy,
   exec service, HTTP proxy all terminate at the gate over one
   local socket. There is no second road to build policy on.
3. **Exec service (gated shell)** — the biggest current hole. The
   agent requests a command; the gate classifies it (binary
   allowlist, argument policy, cwd jail, effect class), receipts
   it, and runs it in a sub-cage with scrubbed env. Output returns
   through the taint tracker (untrusted output taints the principal).
4. **HTTP egress proxy** — destination allowlist + reputation check
   (shipped component, new surface) + brokered credential injection.
   Direct connections from the agent are impossible (L3 network).
5. **Credential broker (existing, widened)** — SDK/API calls the
   agent makes through libraries still need credentials; inside the
   cage those calls go to the egress proxy, which injects the
   brokered credential after a policy check. The agent holds only
   short-lived, scoped lease tokens — never the raw secret.

## Effect-surface matrix (today → cage)

| Surface | Today | With cage |
|---|---|---|
| MCP tools | gated + receipted | unchanged (hero feature) |
| Shell/bash | **ungated — the hole** | exec service: classified, receipted, jailed |
| Direct API/SDK calls | agent holds own keys | only via egress proxy + brokered injection |
| HTTP fetch/browser | ungated | egress allowlist + reputation |
| Filesystem writes | anywhere process can | workspace jail only |
| Credential files/env | readable if present | absent (scrubbed + masked) |
| Cloud metadata (169.254) | reachable | unreachable (network confinement) |
| Child processes/daemons | inherit everything | inherit cage; supervisor kills tree |

## Threat model

**Bounded by cage:** prompt-injected agent exfiltrating via shell,
reading host credentials, writing outside workspace, calling cloud
APIs with stolen ambient keys, persisting via daemons/cron.

**Not solved by cage (labelled, not hidden):** the agent persuading
a human approver; misuse *within* mandate scope (needs taint +
budgets, shipped layers); downstream service compromise; kernel/
cage-implementation bugs; side channels; data the agent legitimately
reads inside its workspace and encodes into allowed egress
(taint + egress allowlist mitigate, do not eliminate).

## Platform phasing

- **Phase 1 — Linux:** user/mount/net namespaces + landlock +
  seccomp. Beachhead: local CLI coding/support agents (the exact
  unsandboxed case). Falsifiers: escape suite (metadata fetch,
  `~/.ssh` read, exec outside allowlist, write outside workspace,
  direct socket bypass — all denied + receipted) **and** task suite
  (real agent tasks complete inside the cage).
- **Phase 2 — surfaces:** exec service hardening, HTTP proxy as
  default egress, SDK credential injection patterns.
- **macOS/Windows:** honest later phases (sandbox mechanisms
  differ and are weaker/less direct); Linux-first is a scope
  decision, not an oversight to paper over.

Explicit non-goal: competing with general sandbox/VM products
(gVisor, Firecracker). The cage is *agent-shaped*: supervisor +
gate + broker as one unit, sized for CLI agents, not arbitrary
untrusted code at datacenter scale.

## Framing (hero benefit, current vs vision)

- **Shipped today (feature-level):** *"Every MCP tool call checked
  against a signed mandate before it runs — and provable offline
  afterward."* True, narrow, keep it as the feature headline.
- **Vision (product-level):** *"Run agents in the real world —
  outside sandboxes — by making their reach physically smaller
  than their authority: confined process, brokered credentials,
  every effect checked and receipted."*

One-liner (vision): **We help teams run autonomous agents on real
machines by giving them scoped authority instead of ambient access —
confined so they *can't* reach beyond it, checked before every
effect, provable after.**

## Open decisions (operator choices, not yet taken)

> Resolved 2026-12-27 — see "Decisions" at top (defaults approved;
> #3 amended to the universal-surface scope). Kept below as the
> original options record.

1. Exec policy strictness: binary allowlist-only vs classified
   allow (broader, riskier) for the shell service.
2. Network default: deny-all egress except gate (strictest) vs
   allowlist-by-mandate destinations at cage start.
3. macOS/Windows: wait for Linux proof, or parallel scoping now?
4. Cage as binary (`agentid cage`) vs library/emdedded supervisor
   for platforms that embed agents (IDEs, CI runners).
