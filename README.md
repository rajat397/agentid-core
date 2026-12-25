# agentid

*An agent acted. Prove who authorized it.*

**Give agents scoped authority, not your credentials. Deny what exceeds it; prove the rest.**

## The loop (final state)

1. **Define once** — one signed mandate per agent in Git: systems, effects, caps, approvers, expiry.
2. **Broker** — real credentials stay at the gate on routed paths; the agent gets scoped, expiring authority.
3. **Prove** — every verdict is signed and hash-chained; auditors verify offline, no vendor call.

Mandate shape (`agentid compile` accepts this as JSON or a YAML subset and emits a loadable bundle; `agentid sign` adds a signed envelope):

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
| Mandate | `agentid compile` (mandate + tools registry → bundle), signed versions via `agentid sign`; `agentid pack build` produces one signed pack with attenuation-checked per-harness projections | One pack enforced across every harness |
| Credentials | Wrapper-held on routed paths; opt-in lease broker (env/file/command/chain/Vault/AWS Secrets Manager/GCP Secret Manager); gate keys via file, AWS/GCP KMS, or an external signing command | JIT scoped virtual credentials |
| Approvals | Durable workflow, authenticated HTTP review, Slack paging + interactive buttons, HMAC-signed callbacks, OIDC operator identity (JWKS file or URL) | Channel-native ticket/IdP transports, envelope-bound |
| Revocation | Expiry structural; signed status lists with live freshness, monotonic versions, pull + authenticated HTTP push; recertification, kill switches, break-glass | Instant revoke bounded by the declared max-age (bundle TTL + status max-age + clock skew); recertification on schedule (periodic mandate review; not certification of the product) |

*Expiry is structural and revocation is bounded by the declared status max-age (pull or authenticated push); anchoring is operator-scheduled. The pilot proves what is real; `docs/ideal-state/IMPLEMENTATION.md` is the point-by-point implementation ledger.*

## See it

The narrated walkthrough follows one purchase end to end and explains each
step as it happens. The preview below is one frame every three seconds;
[watch the full video](playground/public/flow-demo.mp4), or see it live on the
[flow page](https://rajat397.github.io/agentid-core/#flow). Recorded with
[agenttape](https://github.com/rajat397/agenttape).

[![The narrated flow walkthrough](playground/public/flow-preview.gif)](playground/public/flow-demo.mp4)

## The problem

Agents inherit broad standing credentials. Possessing the token becomes permission to act, so an irreversible production action can execute outside the intended mandate — and afterward nobody can independently prove who authorized it.

## Prove it in 60 seconds

```bash
go run ./cmd/agentid demo
go run ./cmd/agentid evidence export --demo --out bundle.json
go run ./cmd/agentid evidence verify --file bundle.json
```

A blocked over-cap call, an approved call, and an offline-verified bundle. Demo fixtures only — not production enforcement.

## Start

Install a verified release (requires `cosign`; Homebrew and the container image are described in [reference/install.md](docs/reference/install.md)):

```bash
brew install rajat397/tap/agentid        # Homebrew tap
# or, with cosign installed:
AGENTID_VERSION=<release> bash <(curl -fsSL "https://github.com/rajat397/agentid-core/releases/download/${AGENTID_VERSION}/install.sh")
# or run the signed container:
docker run --rm ghcr.io/rajat397/agentid-core:<release> version
agentid quickstart --out ./quickstart
```

The npm launcher (`npx @agentid/cli`) is prepared in `packages/npm/agentid` but not published yet.

Or from source (Go 1.27):

```bash
go install github.com/rajat397/agentid-core/cmd/agentid@latest
agentid quickstart --out ./quickstart
```

Expected shape: `blocked calls: 1`, `downstream executed: 1 call(s)`, `verify: offline VERIFIED`.
Current release: [v0.4.0](https://github.com/rajat397/agentid-core/releases/tag/v0.4.0) (signed binaries, checksums, Homebrew formula, container image).

## Why not just a hook?

Managed hooks can block local commands; hooks are decision-only for mapped tools.

|  | Managed hook | Agentid on routed MCP/PEP paths |
|---|---|---|
| Credentials | Agent/user environment | Broker holds real credentials at the gate |
| Scope | One harness | One signed pack per agent (per-harness projections ship); central enforcement across harnesses is the target |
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
go run ./cmd/agentid evidence provision-bucket --bucket NAME --object-lock   # S3 backend
go run ./cmd/agentid verify-signed --artifact <file>
go run ./cmd/agentid verify-tsa --resp RESP.der --cacert ROOT.pem [--head HEX]

# Author and sign
go run ./cmd/agentid mint-dev --out ./dev
go run ./cmd/agentid compile --mandate mandate.yaml --tools tools.json --out ./bundle
go run ./cmd/agentid sign --mandate mandate.json --signer signer.pem --out signed.json
go run ./cmd/agentid template sign|verify|use|fetch ...
go run ./cmd/agentid pack build|verify|apply|fetch ...
go run ./cmd/agentid classify propose|sign|apply ...

# Operate
go run ./cmd/agentid doctor [--config mcp.json | --import settings.json | --import-mcp client.json | --import-matrix --root DIR | --discover tools.json | --discover-live --command CMD|--url URL] --out DIR
go run ./cmd/agentid receipts summary|promote|monitor|simulate ...
go run ./cmd/agentid anchor --sink DIR --signer signer.pem --out anchors.jsonl [--interval 1h]
go run ./cmd/agentid rotate [status|request|approve] ...   # dual-control request/approve
go run ./cmd/agentid pq drain --queue DIR --key SEEDFILE

# Lifecycle and public verification
go run ./cmd/agentid demo
go run ./cmd/agentid w5-demo --out ./w5-artifact
go run ./cmd/agentid serve --bundle bundle.json --addr 127.0.0.1:8080
go run ./cmd/agentid mcp-serve --config mcp.json --addr 127.0.0.1:8090 --auth-token-env TOKEN
go run ./cmd/agentid hook-serve --config mcp.json --addr 127.0.0.1:8099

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
| Any other framework | HTTP gate (`hook-serve`, `POST /v1/pre-tool`) | [http-gate.md](docs/reference/http-gate.md) |

## Docs

| Guide | Read it to... |
|---|---|
| [reference/quickstart.md](docs/reference/quickstart.md) | Get from cold clone to an offline-verified receipt |
| [reference/install.md](docs/reference/install.md) | Install a verified release (Homebrew tap, installer, container, go install) |
| [architecture/overview.md](docs/architecture/overview.md) | Understand components, constraints, flows and open questions |
| [architecture/ideal-state-design.md](docs/architecture/ideal-state-design.md) | Read the exhaustive design, decision records and the §9 today/target ledger |
| [architecture/target-completion-design.md](docs/architecture/target-completion-design.md) | Read the design for the remaining target items (pack, control plane, regions, HSM, import matrix, classification) |
| [market/ecosystem-fit-research.md](docs/market/ecosystem-fit-research.md) | See the sourced evidence of the problem, the ecosystem we integrate with, and where agentid does not fit |
| [TRY-IT.md](docs/TRY-IT.md) | Follow the executed Go-only getting-started guide |
| [ops/anchoring.md](docs/ops/anchoring.md) | Schedule the anchoring loop (systemd/cron) |
| [ops/otel-collector.md](docs/ops/otel-collector.md) | Wire OTLP spans into a collector |
| [ops/tsa.md](docs/ops/tsa.md) | Provision, pin and rotate an RFC 3161 TSA root |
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

Delegations and receipts carry ES256 and ML-DSA-65 signatures; the Go verifier checks both offline. The Go test suite is the conformance check; no second-language implementation is shipped.

Every claim about a standard is checked against the normative text in [reference/standards-matrix.md](docs/reference/standards-matrix.md), with the audit trail and our own corrections in [reference/verification-log.md](docs/reference/verification-log.md).

## Limits

Not tamper-proof storage: receipts are tamper-evident. Not a certified product. Not a substitute for your own threat model: see [security/threat-model.md](docs/security/threat-model.md). RFC 3161 responses verify in-process against pinned roots (`verify-tsa`); TSA contracting and rotation are operator-run. No second-language PQ verifier is shipped; see [reference/hardening.md](docs/reference/hardening.md) and [LIMITATIONS.md](docs/LIMITATIONS.md) for the full ledger.

## Contact

- Security issues: super.agent.universe@gmail.com (see [SECURITY.md](SECURITY.md))
- Bugs and feature requests: GitHub issues
- Design critique: open an issue naming the constraint you disagree with

## License

This repository is Apache-2.0 open core. The commercial operator layer lives in a separate private module under its own license. The boundary is documented in [reference/licensing.md](docs/reference/licensing.md). Contributions require DCO sign-off.
