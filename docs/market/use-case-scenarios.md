# Use-case scenarios: real-world tools where agentid fits

**Living document** · started 2026-12-14 · append-only; newest entries at the bottom of each section.
**Purpose:** pick concrete scenarios with real OSS tools, then set them up locally and show
measured value from agentid rather than asserting it.
**Companion:** `docs/market/ecosystem-fit-research.md` (sourced evidence of the problem).

---

## 1. Scenario shortlist (research pass)

Produced by `scout-researcher` (tool facts verified from local installs/package docs on
2026-12-15) and judged by `scout-gap-analyst`. Local setup is deliberately not part of this pass.

### 1.1 Root question

`wrap` gates the **call**, not the **capability**. A scenario is a genuine gap exactly to the
extent that (i) one allowed call grants unbounded side effects the mandate cannot see
(arbitrary code/query tools), and (ii) the child's ambient credential survives a denial and is
reachable outside the gated path (wrap does not strip env). agentid's durable increment is
therefore **signed per-action authorization + portable evidence**, not isolation.

### 1.2 Gap groups

- **G1 Credential co-residence / ambient authority** (all 8): the wrapped child keeps its
  env/credential; a denial stops one call but does not remove the credential. Only the HTTP
  gate structurally denies before the tool body runs.
- **G2 Argument-level authority** (Chrome, Docker, Neo4j, Postgres, K8s): one tool = arbitrary
  JS/shell/SQL/Cypher; a name-level mandate is not enough.
- **G3 No signed per-action mandate or portable receipt** (all 8): PATs, kubeconfigs, DSNs,
  cookies are coarse, long-lived, and unauditable. This holds even where blast radius is
  already contained - the clearest agentid increment.
- **G4 Existing mitigations already cover part**: Git `--repository`, Postgres read-only mode,
  Kubernetes RBAC, GitHub fine-grained PATs, Chrome's dedicated profile. Honest positioning:
  in several cases the tool/platform, not agentid, is doing the containing.

### 1.3 Ranked list with verdicts

| # | Tool (URL) | Surface | Gap verdict | Confidence |
|---|---|---|---|---|
| 1 | Chrome DevTools MCP (github.com/ChromeDevTools/chrome-devtools-mcp) | wrap | Partially covered: dedicated profile mitigates the default; aimed at the everyday profile, `evaluate_script` is arbitrary authority. Arg-level gating weak. | Tool facts verified; wiring inferred |
| 2 | Git MCP server (modelcontextprotocol/servers · src/git) | wrap | Partially covered: `--repository` is confinement, not authorization; destructive verbs gateable. | High |
| 3 | Docker MCP server (ckreiling/mcp-server-docker) | wrap | **Genuine gap, highest severity**: root-equivalent socket; `exec_container`/`run_container` = host compromise. | Tool facts verified; wiring inferred |
| 4 | GitHub MCP server (github/github-mcp-server) | wrap | Partially covered: PAT scopes cap blast radius; increment is per-action signed authorization + receipt. | README-verified |
| 5 | Neo4j Cypher MCP (neo4j-contrib/mcp-neo4j) | wrap | **Genuine gap, medium**: clean read/write tool split, but an allowed write is arbitrary Cypher. | PyPI README verified |
| 6 | PostgreSQL MCP Pro (crystaldba/postgres-mcp) | wrap | Largely covered for read-only use (its restricted mode is the real mitigation); gap is write mode. | README/source verified |
| 7 | Kubernetes MCP server (containers/kubernetes-mcp-server) | wrap | Largely covered if RBAC is right; gap is the common cluster-admin kubeconfig (`pods_exec` = cluster-wide code). | README verified |
| 8 | LangGraph (langchain-ai/langgraph) | hook-serve | **Genuine architectural gap**: no signed per-call mandate or portable receipt; the HTTP seam is where deny happens before execution. | Seam documented; snippet sketched, not run |

### 1.4 Drops and their reasons

- **Chrome DevTools MCP** - dropped from the demo shortlist: capability = credential, arg gating
  is weak against `evaluate_script`, login-dependent, and the dedicated profile already
  mitigates the default case → mostly evidence, little blast-radius reduction. Stays in the map.
- **LangGraph** - dropped from the demo shortlist: no visible artifact and per-graph integration
  burden. Kept as the strategic framework gap.
- **No-account constraint** excludes SaaS MCP servers (Stripe, Slack, Gmail, Sentry), AWS MCP
  (needs credentials), and Letta (needs a model).

---

## 2. Scenarios picked

**For a local, hermetic demo** (visible and harmless):
1. **Git MCP** - `reset --hard`/`commit` denied with a signed receipt, repo unchanged.
2. **PostgreSQL MCP Pro (local, seeded)** - honest story: read-only mode already mitigates; a
   denied destructive `execute_sql` still yields a signed receipt.
3. **Neo4j Cypher MCP (local)** - read/write tool split gives a clean tool-level deny.

**For real customer value:**
1. **GitHub MCP** - ubiquitous, destructive ops, receipts matter, PAT scopes are coarse.
2. **Kubernetes MCP** - cluster-admin kubeconfigs are the norm; per-action mandate + receipt
   around `pods_exec`/delete is a real control.
3. **Docker MCP** - root-equivalent socket, highest severity.

**Scenario 01 executed:** Git MCP under a mandate, validated end-to-end - see `docs/market/scenarios/01-git-mcp.md` (real run, real findings).

---

## 3. Local setup logs

### 02-browser-workflow - real recorded screen (2026-12-15)

- Surface: a real Chrome window on Xvfb (:99) executing `workflow.html` against
  a real `agentid mcp-serve`, via `tools/scenariobridge` (same-origin proxy).
- Recorded with `ffmpeg -f x11grab` (920x620, 15 fps, 20 s) into
  `intent-work/scenario-media/02-browser-workflow/workflow.mp4` plus extracted
  screenshots.
- Verified content by DOM dump (independent of pixels): read tool ALLOWED with
  receipt, $5000 purchase DENIED, unknown tool DENIED.
- Why this and not a literal desktop capture: no terminal emulator window can
  be created in this environment; Xvfb + headed Chrome does work, so the video
  is a genuine recording of a real browser window, not the user's desktop.

### 03-terminal-gotty - real terminal + headed Chrome, perceived and verified (2026-12-16)

- Real terminal (gotty PTY over HTTP) in a real headed Chrome window on Xvfb,
  recorded with ffmpeg x11grab: `intent-work/scenario-media/03-terminal-gotty/terminal-workflow.mp4`.
- Perception wedge built (`tools/videoinspect`, node + tesseract.js WASM, no root):
  frames -> OCR -> `timeline.json`/`transcript.txt`, then assertions
  (`check.mjs`: presence, order incl. within-frame position, persistence, motion)
  with `node --test` self-tests.
- The perceived transcript matches the workflow: allowed read with receipt,
  denied commit with receipt id, unchanged log, 3 receipts (1 denied, 2 allowed).
- Supersedes the rendered replay in 01 for "real screen" purposes; 01 remains the
  PTY-session record.

## 4. Lessons and updates

- 2026-12-15: the honest split is "authorization + evidence everywhere, blast-radius reduction
  only when the tool surface is fine-grained". Scenarios are ranked on that, not on drama.

---

## 5. Mined from the founder Q&A (2026-12-15)

Source: `/home/rajat/agent-identity/intent-work/agentid-founder-qa/transcript.md`
(Rounds 8, 13-18, 19-27). This section expands the OSS-server list above with the
product's own canon of trust use cases and the agent categories they come from.

### 5.1 Real-world agent categories the founder named (Rounds 8/14)

Interactive coding agents (Claude Code, Cursor, Codex, opencode, Continue, Cline, Aider);
autonomous software builders (Devin-like, GitHub coding agents, SWE-agent, Replit, v0, Lovable);
browser/computer-use agents (Operator, Computer Use, Browserbase/Stagehand, Skyvern);
enterprise workflow/IT (ServiceNow, Agentforce, Copilot Studio, Agentspace, Amazon Q, watsonx);
customer support (Intercom Fin, Zendesk AI, Decagon, Sierra); sales/marketing (11x, Artisan, Clay);
voice (Vapi, Retell, Bland); data/analytics/research; security/cloud-ops; RPA (UiPath,
Power Automate); finance/procurement; healthcare/legal verticals; personal productivity;
embedded SaaS agents; multi-agent frameworks (LangGraph, CrewAI, AutoGen, Semantic Kernel,
Google ADK, OpenAI Agents SDK, LlamaIndex); physical/robotics.

### 5.2 The ten canonical trust use cases (Round 14) and local testability

| # | Use case | Locally testable without accounts? | Surface |
|---|---|---|---|
| 1 | Coding agent with repo/cloud creds: local work proceeds, destructive production actions need bound approval | Yes (git MCP + hook) | wrap / hook |
| 2 | Isolated autonomous builder gets scoped temporary access, not a broad token | Yes (broker + mock downstream) | mcp-serve |
| 3 | Support agent: refunds under cap auto-proceed, above cap need approval, all receipted | Yes (mock payment downstream) | mcp-serve / hook-serve |
| 4 | IT helpdesk: routine resets proceed, privilege grants need approval | Yes (mock IdP/admin downstream) | hook-serve |
| 5 | Cloud/FinOps agent: spend inside budget, hard stop above mandate | Yes (mock billing downstream) | hook-serve |
| 6 | Data agent: approved queries proceed, restricted joins/exports need approval, receipts carry references not raw data | Yes (Postgres MCP local) | wrap / hook-serve |
| 7 | Incident-response agent: preapproved containment fast, expansion needs approval | Yes (scripted tool calls) | hook-serve |
| 8 | Sales agent: CRM writes and outreach inside consent/spend limits | Yes (mock CRM) | hook-serve |
| 9 | Browser/purchasing agent: in-mandate transactions proceed, payments/contracts escalate | Partially (Chrome DevTools MCP) | wrap |
| 10 | Multi-agent workflow: subagents provably only narrow authority | **Yes, pure gate logic** | Act / delegation chain |

### 5.3 Better scenarios this mining adds (to test next)

- **S-A Multi-agent attenuation (use case 10)** - no external tool, fully local: build a
  two-hop delegation chain where the subagent is narrower, then a widening child; the gate
  must deny the widening hop. This is the product's most distinctive claim and the easiest
  to prove end-to-end.
- **S-B Refund agent with threshold + broker (use case 3)** - mock payment downstream, cap
  below/above, approval bound to the envelope, credential held by the gate, every outcome
  receipted. The approval review endpoint (`mcp-serve`) makes this a complete loop.
- **S-C Data export with egress control (use case 6)** - Postgres MCP Pro local; an export
  tool requires approval while ordinary queries proceed; receipts carry data references.
- **S-D Incident containment (use case 7)** - scripted calls: containment action allowed fast,
  a scope-expanding action requires approval.
- **S-E CI triage agent** - the pattern from the real incidents (Gemini CLI, Claude Code
  Action): an agent processing untrusted issue text calls a tool; the gate holds the token
  and denies anything outside the triage mandate.

Ranked additions for local testing: **S-A** (pure, distinctive), **S-B** (full approval loop),
**S-C** (real MCP server + data boundary).
