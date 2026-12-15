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

**Next step (not done yet):** local setup of the demo shortlist with real output and receipts.

---

## 3. Local setup logs

_To be filled: per scenario, environment, commands, real output, receipts, verdict on value._

## 4. Lessons and updates

- 2026-12-15: the honest split is "authorization + evidence everywhere, blast-radius reduction
  only when the tool surface is fine-grained". Scenarios are ranked on that, not on drama.
