# agentid

*An agent acted. Prove who authorized it.*

**Give agents scoped authority, not your credentials. Deny what exceeds it; prove the rest.**

## The loop (final state)

1. **Define once** — one signed mandate per agent in Git: systems, effects, caps, approvers, expiry.
2. **Broker** — real credentials stay at the gate on routed paths; the agent gets scoped, expiring authority.
3. **Prove** — every verdict is signed and hash-chained; auditors verify offline, no vendor call.

Target mandate shape (today it is delegation + profile + mappings, three operator files):

```yaml
agent: support-refund-agent
principal: acme-support
environment: production
allow: { systems: [stripe, zendesk], effects: [read, write], refund_usd: 500, monthly_spend_usd: 10000 }
require_approval:
  - { action: refund, above_usd: 500, approver: finance-lead }
  - { effect: production_write, approver: on-call-platform }
deny: [delete_production_data, export_customer_database, grant_admin_access]
expires: 2026-12-31
session_scope: ticket-batch
evidence_retention: 7 years
```

|  | Today (proven) | Target (labeled) |
|---|---|---|
| Mandate | Delegation + profile + mappings | One pack compiles to all three |
| Credentials | Wrapper-held on routed paths | JIT scoped virtual credentials |
| Approvals | Bound workflow slices, partial | Slack/ticket/IdP, envelope-bound |
| Revocation | Expiry structural; status-list partial | Instant revoke + recertification on schedule (periodic mandate review; not certification of the product) |

*Expiry is structural today; binding, revocation, and anchoring remain partial — the pilot proves what is real.*

## The problem

Agents inherit broad standing credentials. Possessing the token becomes permission to act, so an irreversible production action can execute outside the intended mandate — and afterward nobody can independently prove who authorized it.

## Prove it in 60 seconds

```bash
go run ./cmd/agentid demo
go run ./cmd/agentid evidence export --demo --out bundle.json
go run ./cmd/agentid evidence verify --file bundle.json
```

A blocked over-cap call, an approved call, and an offline-verified bundle. Demo fixtures only — not production enforcement.

## Start in 3 commands

```bash
git clone https://github.com/rajat397/agentid-core.git
cd agentid-core
go run ./cmd/agentid quickstart --out ./quickstart
```

Expected shape: `blocked calls: 1`, `downstream executed: 1 call(s)`, `verify: offline VERIFIED`.

## Why not just a hook?

Managed hooks can block local commands; hooks are decision-only for mapped tools.

|  | Managed hook | Agentid on routed MCP/PEP paths |
|---|---|---|
| Credentials | Agent/user environment | Broker holds real credentials at the gate |
| Scope | One harness | Target: one mandate pack across routed harnesses |
| Evidence | Local logs/prompts | Signed, portable receipts |
| Audit | Vendor/harness-dependent | Verify offline without our service |

If managed hooks plus PR review plus SIEM already meet your needs, hooks may be enough.

**Apache-2.0 core · No vendor call · Your keys, your receipts.**

*Only calls routed through the gate are covered; unwrapped paths are out of scope.*

> Status: open-core early access. Apache-2.0 interface; commercial operator layer by contact.

`agentid` replaces ambient authority with scoped delegated authority on routed paths. It brokers credentials outside the agent on MCP/PEP paths, binds a signed, narrow envelope to each consequential tool call, gates execution before downstream, and emits receipts an auditor can verify offline without trusting a hosted service.

Go 1.27 standard-library core. The root module has no external Go modules; optional adapters such as `optional/spire` are separate modules. Dual-signed by default with ES256 plus ML-DSA-65.

Verify the checkout with `go test ./...` after the quickstart.

## Why?

Agents are a new kind of principal. They act on behalf of someone, inherit limited authority, call tools with side effects, and leave records that are normally just their own logs. `agentid` gives that problem four small primitives:

| You want to... | agentid gives you |
|---|---|
| Decide an action from canonical facts | `agentid` action envelope: `action`, `system`, `resource`, typed attributes |
| Keep downstream credentials away from the agent | `agentid wrap` MCP stdio proxy and the MCP wrapper PEP |
| Bound what the agent may do | delegation chains, seven typed predicates, budgets, stage ceilings, provenance taint |
| Prove a decision months later | signed, hash-chained receipts, status lists, anchors, portable evidence bundles |
| Revoke authority when a person leaves | signed status lists; commercial SCIM ingestion in `agentid-enterprise` |
| Answer erasure and retention questions | commercial erasure executor, deletion receipts, and archive-before-prune retention in `agentid-enterprise`; public `VerifyArchive`, `IsTombstoned`, and `DetectAnchorGaps` |
| Wire an existing harness | 8 adapters and one CLI decision service |

Everything is expressed as a signed profile plus command-line workflows. There is no hosted verification path.

## Quick start

### 1. Install Go 1.27

Go 1.27 is required for `crypto/mldsa` in the standard library. The root core module has no external Go modules.

```bash
go version
```

### 2. Get to the first verified receipt

```bash
git clone https://github.com/rajat397/agentid-core.git
cd agentid-core
go run ./cmd/agentid quickstart --out ./quickstart
```

The quickstart runs a real MCP HTTP path: a credential-holding PEP blocks an over-cap tool call, allows an approved tool call, exports both receipts into a bundle and verifies them offline. `go run ./cmd/agentid demo` shows the full lifecycle including tamper detection.

### 3. Export and verify evidence

```bash
go run ./cmd/agentid evidence export --demo --out bundle.json
go run ./cmd/agentid evidence verify --file bundle.json
go run ./cmd/agentid verify-signed --artifact /path/to/cross-artifact.json
```

The bundle contains receipts, chains, the validation profile, status tokens, anchors and signer keys. The verifier checks the math, not our service.

### 4. Wrap a live MCP path

```bash
go run ./cmd/agentid wrap --config spec/validation-profile.example.json -- <your-mcp-server>
```

The agent sees ordinary JSON-RPC tools. The wrapper holds downstream credentials, maps `tools/call` into action envelopes, validates before execution, and receipts every decision.

## CLI usage

```bash
# Inspect and verify
go run ./cmd/agentid profile
go run ./cmd/agentid evidence export --demo --out bundle.json
go run ./cmd/agentid evidence verify --file bundle.json
go run ./cmd/agentid verify-signed --artifact <file>

# Lifecycle and public verification
go run ./cmd/agentid demo
go run ./cmd/agentid w5-demo --out ./w5-artifact
go run ./cmd/agentid serve --bundle bundle.json --addr 127.0.0.1:8080

# Adapters
go run ./cmd/agentid wrap --config <profile> -- <mcp-server>
go run ./cmd/agentid claude-hook
```

`w5-demo` writes `evidence-bundle.json` and `receipt.json` showing a tool schema change after approval denied before downstream credential use, with an offline-verifiable signed receipt.

The commercial operator layer lives in the private `agentid-enterprise` module and is available only under a written license. See [reference/licensing.md](docs/reference/licensing.md).

## Adapters

| Harness | Entry point | Reference |
|---|---|---|
| MCP stdio | `agentid wrap` | [mcp-transport-adapter.md](docs/reference/mcp-transport-adapter.md) |
| Claude Code | `PreToolUse` hook | [claude-code-hook.md](docs/reference/claude-code-hook.md) |
| LangChain / LangGraph | one middleware line | [langchain-adapter.md](docs/reference/langchain-adapter.md) |
| Google ADK | `before_tool_callback` | [adk-adapter.md](docs/reference/adk-adapter.md) |
| CrewAI | `PRE_TOOL_CALL` hook | [crewai-adapter.md](docs/reference/crewai-adapter.md) |
| Semantic Kernel / AutoGen | filter + intervention handler | [sk-autogen-adapter.md](docs/reference/sk-autogen-adapter.md) |
| OpenAI Agents SDK | tool-input guardrail | [openai-adapter.md](docs/reference/openai-adapter.md) |
| n8n | importable gate sub-workflow | [n8n-adapter.md](docs/reference/n8n-adapter.md) |

## Docs

| Guide | Read it to... |
|---|---|
| [reference/quickstart.md](docs/reference/quickstart.md) | Get from cold clone to an offline-verified receipt |
| [architecture/overview.md](docs/architecture/overview.md) | Understand components, constraints, flows and open questions |
| [reference/standards-matrix.md](docs/reference/standards-matrix.md) | Check every NIST/IETF claim against the normative text |
| [reference/constraints.md](docs/reference/constraints.md) | Write action envelopes, predicates and stage ceilings |
| [reference/mcp-wrapper.md](docs/reference/mcp-wrapper.md) | Understand where credentials are held and how denial is returned |
| [reference/policy-combining.md](docs/reference/policy-combining.md) | See deny-overrides, implicit deny and obligation union |
| [reference/evidence-bundle.md](docs/reference/evidence-bundle.md) | Verify a bundle offline |
| [reference/verification-api.md](docs/reference/verification-api.md) | Mount `/receipts/verify` and `/v1/keys` for third parties |
| [reference/otel-evidence.md](docs/reference/otel-evidence.md) | Correlate five spans with receipts and raise `agentid.mismatch` |
| [reference/long-horizon-evidence.md](docs/reference/long-horizon-evidence.md) | Anchor the ledger head with RFC 3161 or customer keys |
| [reference/hardening.md](docs/reference/hardening.md) | Read coverage gaps and unresolved verification limits |

Operator guides (config, key lifecycle, control plane, registry, erasure, retention and observability) live in the private `agentid-enterprise` module.

| [reference/install.md](docs/reference/install.md) | Verify and install signed release binaries |
| [reference/releases.md](docs/reference/releases.md) | Semver, release checklist and security release process |
| [UPGRADING.md](UPGRADING.md) | Compatibility matrix, upgrade and rollback procedure |

## Evidence, not adjectives

Delegations and receipts carry ES256 and ML-DSA-65 signatures; the Go verifier checks both offline. A frozen conformance oracle remains in the repository as a development check, not as a second supported implementation.

Every claim about a standard is checked against the normative text in [reference/standards-matrix.md](docs/reference/standards-matrix.md), with the audit trail and our own corrections in [reference/verification-log.md](docs/reference/verification-log.md).

## Limits

Not tamper-proof storage: receipts are tamper-evident. Not a certified product. Not a substitute for your own threat model: see [security/threat-model.md](docs/security/threat-model.md). CMS chain verification and second-language PQ verification remain unresolved; see [reference/hardening.md](docs/reference/hardening.md).

## Contact

- Security issues: super.agent.universe@gmail.com (see [SECURITY.md](SECURITY.md))
- Bugs and feature requests: GitHub issues
- Design critique: open an issue naming the constraint you disagree with

## License

This repository is Apache-2.0 open core. The commercial operator layer lives in a separate private module under its own license. The boundary is documented in [reference/licensing.md](docs/reference/licensing.md). Contributions require DCO sign-off.
