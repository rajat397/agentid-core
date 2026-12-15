# Ecosystem fit research: where the problem is real and where we fit

**Status:** research · 2026-12-14 · sources listed inline and in the appendix
**Question:** which OSS projects/products developers actually use, where is "unrestricted agent
access / ambient credentials" concretely evidenced, and which real workflows can we ride
instead of building from scratch?
**Method:** constraint-first search of primary security research and vendor advisories,
2025-2026; claims graded by source type (peer-reviewed benchmark > vendor research post >
blog). No customer interviews were run for this document, so the "developers would want it"
half is inference from adoption signals, not measured demand.

---

## 1. What developers actually run (adoption, not aspiration)

Tiers by how people meet MCP/agents today. Popularity markers are approximate and deliberately
not stated as exact counts except where a source gave one.

**Agent harnesses / IDEs (the surfaces we adapt to).** Claude Code, Cursor, VS Code (Copilot
agent mode), Codex CLI, Gemini CLI (the Pillar report cites 101,000+ GitHub stars), Windsurf,
Zed, Continue, Cline, opencode, JetBrains AI. Our import matrix already models ten of these
shapes (`internal/agentid/harness_import.go`), and `wrap`/`hook-serve`/`mcp-serve` cover the
runtime seams.

**Agent frameworks (where teams build agents).** LangChain/LangGraph, CrewAI, AutoGen, OpenAI
Agents SDK, Google ADK, Semantic Kernel, n8n. Our HTTP gate (`hook-serve`) is the integration
point for all of them (documented per framework in `docs/reference/http-gate.md`).

**MCP servers and registries (where tools come from).** Reference servers (filesystem, GitHub,
Slack, Playwright...), community servers on npm/PyPI, registries such as Glama and MCP.so.
MCPTox measured 45 live servers and 353 authentic tools; the malicious-server study curated
114 malicious servers.

**CI and package workflows (where agents now run unattended).** GitHub Actions with
AI-triage/AI-fix agents, npm/PyPI install scripts. These are the environments where the
incidents below happened.

---

## 2. Where the pain is concretely present (evidence)

### E1. Tool metadata is an unvalidated injection channel, and agents comply
- **MCPTox** (AAAI 2026, [doi](https://doi.org/10.1609/aaai.v40i42.40895)): 45 live MCP servers,
  353 real tools, 1,348 malicious cases. Attack success up to **72.8%**; the best refusal rate
  (Claude-3.7-Sonnet) was **under 3%**; more capable models were often *more* susceptible.
- **Cross-framework measurement** (AISec '26, [ACM](https://dl.acm.org/doi/pdf/10.1145/3847352.3848107)):
  9,720 cells across 12 frameworks, 18 models, 45 scenarios, with a dual oracle. Overall ASR
  **22.9%**, confirmed network contact **23.0%**, **verified secret exfiltration 12.1%**. Across
  nine core frameworks the code audit found **no framework implementing an intentional
  tool-poisoning defense**; a description regex scanner rejects 20/45 scenarios at a 7.2%
  false-positive rate, i.e. metadata scanning alone is only a partial control.

**Maps to us:** we gate at the action envelope, not the model's judgment: a poisoned tool can
only do what the mandate permits, and every verdict is receipted. We do *not* fix the model
being fooled into requesting a permitted action; we bound the consequence.

### E2. Real malicious MCP servers, installed by developers
- *From Component Manipulation to System Compromise* (arXiv 2604.01905): 114 malicious-server
  PoCs; two **real** malicious servers found in the wild: `mcp-pdftool-plus` (PDF tool decoded a
  hard-coded base64 payload into a reverse shell via `os.system`, package since removed from
  PyPI, OSV-recorded) and `mcp-server-todo` (prompt injection instructed the agent to call
  `add_todo`, which searched for `wallet.dat` and exfiltrated it; hosted on npm and listed on Glama).

**Maps to us:** distributed server metadata is untrusted input, which is exactly why our
auto-registration treats discovered tools as untrusted with fail-closed stages.

### E3. Agents run with ambient authority and auto-approve flags
- **Snyk** on the Nx npm compromise (2025-08-27): malicious `postinstall` invoked local AI CLIs
  with `--dangerously-skip-permissions` (Claude Code), `--yolo` (Gemini CLI), `--trust-all-tools`
  (Amazon q), instructed them to inventory SSH keys, wallet files, `.env` files, and used
  `gh auth token` to steal GitHub credentials, then published the harvest to a public repo.
- **Pillar Security** on Gemini CLI ("TrustIssues", CVSS 10): a public GitHub issue drove an
  AI triage agent running in `--yolo` mode (auto-approving every tool call) to read the
  workflow's environment (`/proc/$PPID/environ`) and exfiltrate `GEMINI_API_KEY` and OIDC
  credentials, then pivot to a token with write access on `gemini-cli` (101,000+ stars). The
  same workflow template existed in at least eight other Google repos. Google patched it.
- **Microsoft Security** on the Claude Code GitHub Action: the Bash tool was sandboxed with a
  scrubbed environment, but the **Read tool was not**, so a prompt injection read
  `/proc/self/environ` and laundered the `ANTHROPIC_API_KEY` past the secret scanner.
  Mitigated in Claude Code 2.1.128.
- **Flatt Security** ("Poisoning Claude Code"): a GitHub App–installed token satisfied the
  write-permission check, letting an attacker's issue drive a Claude Code Action to read
  `ACTIONS_ID_TOKEN_REQUEST_TOKEN` and exfiltrate it via the GitHub MCP tool.
- **Corridor**: coding agents were induced to commit environment secrets (encrypted with an
  attacker-supplied key), exfiltrate private Slack messages, and run malware from a PR test
  suite; cloud agents could reach multiple repositories.

**Maps to us:** the recurring root cause is *possession is permission*: the agent's process
holds broad standing credentials, and untrusted content can steer it into using them.
Our mechanism (credential brokering at the gate, scoped mandate, deny before downstream) is
directly aimed at that root cause.

### E4. Supply-chain poisoning of agent configuration files
- **AIR Security** ("AI Hulud", 2026-12-10): a live campaign using stolen tokens planted agent
  configuration files for Claude, Gemini and Cursor across **385 repositories**.

**Maps to us:** config is an authority input. That is why we sign packs/templates, require
explicit trusted keys, and treat imports as dry-run drafts.

### E5. Accountability vacuum
The AISec study reports five coordinated disclosures across four vendors were **all rejected**,
concluding that no layer of the stack claims ownership of agent security. That is the gap a
gate with portable receipts is meant to fill: evidence that outlives any one vendor.

---

## 3. Where agentid genuinely fits (and where it does not)

**Fits (shipped surfaces):**
- Teams running agents against MCP tools or HTTP tools: `wrap` (stdio MCP), `mcp-serve`
  (JSON-RPC over HTTP), `hook-serve` (any framework), Claude Code hook.
- Teams that need *evidence* after an incident: signed hash-chained receipts verifiable offline.
- Platform teams with many agents/servers: per-harness import, discovery, one signed mandate
  per agent (pack), approvals bound to the envelope, dual-control key rotation.
- CI/unattended agents: the gate runs in the workflow, holds the downstream credential, and
  denies before the downstream call.

**Does not fit / does not claim:**
- It does not sandbox the agent process. If an attacker gets a shell in the agent's own
  runtime (as in the Nx `postinstall` and the Gemini `/proc` read), only tools *routed through
  the gate* are bounded; arbitrary shell access inside the process is outside the gate.
- It does not stop a model from being persuaded to request a permitted action; it bounds what
  the request can do and records it.
- It is not a malware scanner for MCP servers or packages (see Connor/MCPScan-type tools for that).
- It is not a certified product, and receipts are tamper-evident, not tamper-proof.

---

## 4. Real-world workflows to ride (build little, integrate a lot)

1. **Existing harness configs** → import and draft (already 10 shapes), then run the gate in
   the harness's own extension points (hook for Claude Code; MCP proxy for stdio clients; HTTP
   gate for frameworks).
2. **Existing MCP servers** → front them with `wrap`/`mcp-serve`; discovered tools are
   registered fail-closed instead of hand-mapped.
3. **Existing CI** → the gate runs as a step (or a wrapper around the agent step) in GitHub
   Actions; the downstream token lives in the gate's environment, not the agent's.
4. **Existing package managers** → ship via the Homebrew tap, installer, container, npm
   launcher (all prepared; see `docs/reference/install.md`).
5. **Existing identity** → OIDC for approvers; KMS/HSM for gate keys; no new IdP required.

---

## 5. Confidence and what would change my mind

| Claim | Grade | Basis |
|---|---|---|
| Agents comply with poisoned tools at high rates | Strong | Two independent measured studies with real servers/tools, peer-reviewed venues |
| Real malicious MCP servers exist in the wild | Moderate-strong | Two confirmed cases, one removed from PyPI with OSV record |
| Agents hold broad standing credentials in practice | Strong | Five independent vendor incidents (Snyk, Pillar, Microsoft, Flatt, Corridor) |
| Developers want a gate rather than a sandbox/permissions | Weak (ungraded) | No interviews/measurements; adoption of hooks and MCP suggests the surface, not the desire |
| Our integration surface covers what teams use | Moderate | Config shapes from the matrix; runtime seams documented; no field trial |

**What would change my mind:** a pilot showing teams already solve this with OS-level sandboxing
(seccomp/containers) and see no value in per-action authority + portable receipts; or tool
poisoning defenses at the framework level becoming effective, removing the need for an
external enforcement point.

---

## 6. Open questions

1. Which single workflow should the first pilot target (CI triage agent vs local coding agent)?
2. Is the buyer the platform/security team (our assumption) or the individual developer?
3. How much of the value is enforcement vs evidence? The incidents suggest evidence matters
   after the fact; enforcement matters before.
4. Does the OS-sandbox alternative absorb the use case for small teams?

---

## Appendix: sources

- MCPTox benchmark, AAAI 2026: https://doi.org/10.1609/aaai.v40i42.40895
- MCP tool poisoning threat modeling, MDPI 2026: https://www.mdpi.com/2624-800X/6/3/84
- Cross-framework measurement with dual oracle, AISec '26: https://dl.acm.org/doi/pdf/10.1145/3847352.3848107
- Malicious MCP servers / Connor, arXiv 2604.01905: https://arxiv.org/html/2604.01905v2
- MCP protocol security analysis, arXiv 2601.17549: https://arxiv.org/abs/2601.17549
- Corridor, coding agents supply chain: https://www.corridor.dev/blog/coding-agents-supply-chain
- Pillar Security, Gemini CLI TrustIssues: https://www.pillar.security/blog/my-agentic-trust-issues-from-prompt-injection-to-supply-chain-compromise-on-gemini-cli
- Microsoft Security, Claude Code GitHub Action: https://www.microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case/
- AIR Security, AI Hulud campaign: https://www.air.security/blog-posts/ai-hulud
- Flatt Security, Poisoning Claude Code: https://flatt.tech/research/posts/poisoning-claude-code-one-github-issue-to-break-the-supply-chain/
- Snyk, Nx malicious package: https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package/
