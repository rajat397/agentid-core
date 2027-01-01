# agentid

*Every serious agent needs scoped authority, not master keys.*

Replace the standing token with scoped, signed authority checked outside the agent before every routed tool call in enforce mode; unwired paths stay uncovered.

Agentid is an authority broker for tool-using agents. A signed mandate
defines what an agent may do. A gate outside the agent process checks
every consequential call against that mandate at runtime, brokers the
real credential only after the check passes, and signs a receipt for
every verdict — allowed or denied — that anyone can verify offline.

No model makes the decision. Deterministic code checks the exact
action against the mandate and answers the same way every time the
inputs are the same. When a call is ambiguous, it goes to a human
approval bound to that exact action, or it is denied.

## What you get

- Your production keys stay at the gate. The agent never receives a
  credential: on an allowed call the gate presents a short-lived,
  narrowly scoped lease downstream itself (exchange-minted where
  configured).
- Money and destructive actions have ceilings written in the mandate:
  budgets, approval thresholds, deny lists. A refund over the limit
  stops *before* execution and waits for approval from the mandate's
  approver role.
- Weekly changes stay reviewable. `agentid steward draft` shows what
  drifted, replays real receipts against the proposed mandate (with
  `--sink`), and widening needs two signatures in a
  predecessor-supplied signed compile.
- After an incident you get proof, not the agent's own log. Every
  verdict lands in a hash-chained receipt signed by the gate (the one
  exception is a signer outage, receipted unsigned and labelled as
  such); anyone can verify offline with pinned keys.
- A crash mid-call never becomes a false success: startup recovery
  reconciles budget holds and lands other orphans as `not_executed`
  or `unknown`. A second call carrying the same approval never
  reaches downstream — across restarts and same-host replicas sharing
  durable stores. (At-most-once, not exactly-once: a crash in the
  consumption window can leave zero executions.)

## Prove it in 60 seconds

From a release binary (signed checksums, `sbom.json` included):

```bash
agentid quickstart --out ./quickstart
```

or from source (Go 1.27):

```bash
go run ./cmd/agentid quickstart --out ./quickstart
```

Expected shape: the over-cap call is blocked before any credential is
released, the approved call executes at most once — a repeat call with
the same approval never reaches downstream — the evidence bundle
verifies offline:

```text
first denied receipt: rcp_…
activation: method=agentid quickstart environment=in-process quickstart (loopback httptest downstream) time_to_first_denied=7ms …
blocked calls: 1
downstream executed: 1 call(s)
verify: offline VERIFIED
```

Measured 2026-12-26 on an AMD Ryzen 3 3250U (Linux x86_64), fresh
HOME, local binary — full record in
[activation-metric.md](docs/reference/activation-metric.md). Re-measure
on your machine; do not reuse the number elsewhere.

## How a call is decided

```mermaid
flowchart LR
    A[Agent proposes a tool call] --> B[Gate stamps the canonical envelope]
    B --> C{Deterministic core}
    C -->|outside mandate| D[Deny + signed receipt]
    C -->|needs a human| E[Approval bound to this exact action]
    E -->|approved| F
    C -->|inside mandate| F[Broker releases a short-lived credential]
    F --> G[Execute]
    G --> H[Signed result receipt, hash-chained]
    H --> I[Anyone verifies offline]
```

Five steps, repeated for every consequential call:

1. **Define once.** One signed, Git-versioned mandate per agent:
   systems, effect classes, budgets, approval thresholds, expiry.
   It compiles into the delegation chain the gate enforces.
2. **Decide at runtime.** Live status, budgets, and approvals are
   checked against the exact action envelope — the thing executed is
   the thing that was decided, byte for byte.
3. **Broker the credential.** The agent never holds the downstream
   secret. On allow, the gate issues a short-lived, narrowly-scoped
   lease (or makes the call itself for connector tools). Leases are
   revocable and expire in minutes.
4. **Receipt everything.** Each verdict mints a signed, hash-chained
   receipt. A crash between deciding and executing recovers as
   `not_executed` or `unknown` — never as a false success.
5. **Verify offline.** Bundles verify with pinned keys, no network,
   no vendor call. Verdicts re-derive from recorded inputs; a
   re-signed lie still fails.

## Why this shape

Agents act on money, production systems, and other people's data with
credentials that were built for humans. Three things go wrong at once:
the authority is ambient (whatever the token can reach), the check —
if any — happens inside the same process the agent controls, and the
evidence is the agent's own log.

Agentid removes all three on routed paths: authority is scoped and
expires, judgment runs outside the agent, and evidence is signed by
the gate, not written by the actor. This is the same direction Google
DeepMind's [oversight agent](https://deepmind.google/blog/bringing-real-time-security-oversight-to-ai-agents/)
and the FORGE project describe publicly — deterministic checks first,
state kept outside the model, most decisions in code. Where we differ: no LLM tier at all (ambiguous calls go to a bound
human approval or a denial), and authority plus taint labels are
keyed to the principal rather than the session, so restarts and
context compaction do not reset what the agent may do — a read from
an untrusted source in one session still blocks the export in the
next (with a durable taint store configured, in enforce mode; tier
checks apply when the mandate declares data classes).

## What is proven, not asserted

Each mechanism below ships with a falsifier test that fails if the
mechanism is removed. Run any of them:

```bash
go test ./internal/agentid -run 'TestP10|TestP12|TestP13|TestP14|TestP15|TestP16|TestP18|TestMutant'
```

- **Decided = executed.** Any mutation between decision and execution
  is detected before effects (`EN-E004`); approvals bind the exact
  envelope digest, so a transplanted approval fails.
- **At most one effect per approval.** 16 parallel calls with one
  approval reach downstream at most once; the same holds across two
  same-host gate replicas sharing durable stores
  (`TestP12ParallelSameApprovalExactlyOnce`,
  `TestP18TwoReplicasSharedStoresExactlyOnce`).
- **Crash-safe.** Kill -9 after execution started recovers as
  `unknown` with the budget hold retained for reconciliation — never
  `succeeded`, never silently released
  (`TestP12Kill9CrashRecovery`).
- **Overload sheds, never allows.** Past the concurrency bound, calls
  get explicit receipted `OP-E002` denials at every entrypoint.
- **Every bound field is tamper-evident.** Flipping any signed field
  fails verification; `succeeded` without `executed=true` fails both
  verifiers; unknown schema versions are refused explicitly.
- **Offline means offline.** Verification against a recording server
  makes zero network requests (status URIs are never fetched).
- **Mutants with controls.** Credential-leakage, audit-reconstruction,
  and erasure mutants each pair a clean pass with a deliberately
  vulnerable variant the same check must catch.

Full point-by-point status (including what is still partial) lives in
the [implementation tracker](docs/ideal-state/IMPLEMENTATION.md).

## See it

The narrated walkthrough follows one purchase end to end.
[Watch the full video](playground/public/flow-demo.mp4), or read the
[flow page](https://rajat397.github.io/agentid-core/#proof). Recorded
with [agenttape](https://github.com/rajat397/agenttape).

[![The narrated flow walkthrough](playground/public/flow-preview.gif)](playground/public/flow-demo.mp4)

## Install

Verified releases (signed SHA256SUMS + SBOM, container image,
Homebrew formula): [v0.5.0](https://github.com/rajat397/agentid-core/releases/tag/v0.5.0).

```bash
brew install rajat397/tap/agentid
# or, with cosign installed:
AGENTID_VERSION=v0.5.0 bash <(curl -fsSL "https://github.com/rajat397/agentid-core/releases/download/v0.5.0/install.sh")
# or the signed container:
docker run --rm ghcr.io/rajat397/agentid-core:v0.5.0 version
# or from source:
go install github.com/rajat397/agentid-core/cmd/agentid@v0.5.0
agentid quickstart --out ./quickstart
```

Details: [reference/install.md](docs/reference/install.md). The npm
launcher is prepared but not published yet.

## The mandate, in one file

```yaml
agent: support-refund-agent
principal: acme-support
environment: production
allow: { systems: [stripe, zendesk], effects: [read, write], refund_usd: 500, monthly_spend_usd: 10000 }
require_approval:
  - { action: refund, above_usd: 500, approver: finance-lead }
deny: [delete_production_data, export_customer_database, grant_admin_access]
expires: 2026-12-31
session_scope: ticket-batch
evidence_retention: 7 years
```

`agentid compile` turns this plus a tools registry into the signed
bundle the gate enforces. Widening a mandate needs two signatures in
a predecessor-supplied signed compile; changes simulate against real
receipts (with `--sink`) before they apply.

## Status, honestly

Shipped and falsified end to end: mandate compilation and attenuation,
attested identity, bound single-use approvals (including non-amount
effect rules), the canonical envelope, deterministic verdicts with
stable reason codes, brokered just-in-time credentials (including
exchange-minted leases; sender-bound DPoP/mTLS bindings exist at
broker-library level with transport proof as the caller's duty),
crash recovery, receipt verification (external, chain, and hashes,
plus a stdlib Python second verifier — ES256 legs; the ML-DSA-65 leg
reports pending there), tamper-evident evidence with erasure
tombstones, tool discovery with closed-set effect classification and
drift blocking, external-source taint and sensitivity-tier checks
(tier checks inert unless the mandate declares data classes),
signed reputation denials with scoped exceptions, steward drafts for
weekly mandate changes, doctor alerts with deputy escalation
(pull-first via `doctor --alerts`),
activation/doctor gates, overload shedding, offline verification with
re-derivation, the pilot-evidence checker, and the claims gate that
keeps this page honest.

**The cage (`agentid cage run`, Linux):** the agent process
itself is confined — user/mount/network namespaces, jailed
filesystem (read-only root, masked credential paths), scrubbed
environment, no direct egress. Shell execution goes through the
gate (allowlist-only, signed tokens, sub-cage exec children);
network goes through the egress proxy (gate-resolved DNS pinning,
placeholder credential injection, DPoP). MCP calls route through
the gate socket as before. Receipts are hash-chained and
gate-anchored. Direct execve outside the allowlist fails (the allowlisted
dynamic loader can itself invoke readable binaries — a
labelled residual in [docs/LIMITATIONS.md](docs/LIMITATIONS.md));
the agent has no outward road except the gate.
See [docs/vision/v2-cage-confinement.md](docs/vision/v2-cage-confinement.md)
and [docs/architecture/cage-design.md](docs/architecture/cage-design.md).

Still partial (tracked, not hidden): multi-host HA beyond
shared-host locking, a real external timestamping trust root,
per-customer key separation, RFC 8693 subject-token minting, an
actual ephemeral-runner CI proof (local synthetic binding only),
and production-grade evidence from a real deployment. The full ledger is
[docs/LIMITATIONS.md](docs/LIMITATIONS.md) and
[DEFERRED.md](docs/ideal-state/DEFERRED.md).

Only calls routed through the gate are covered; unwrapped paths are
out of scope, and receipts in shadow mode say so.

## Why not just a hook?

Managed hooks can block local commands; they are decision-only and
usually leave evidence in local logs.

|  | Managed hook | Agentid on routed paths |
|---|---|---|
| Credentials | Agent/user environment | Broker-held; agent sees scoped leases |
| Scope | One harness | One signed mandate per agent |
| Evidence | Local logs | Signed, portable, offline-verifiable |
| Audit | Vendor-dependent | Verify without our service |

If hooks plus PR review plus your SIEM already meet your needs, hooks
may be enough.

**Apache-2.0 core · No vendor call · Your keys, your receipts.**

## Docs map

| Guide | Read it to... |
|---|---|
| [reference/quickstart.md](docs/reference/quickstart.md) | Get from cold clone to an offline-verified receipt |
| [reference/install.md](docs/reference/install.md) | Install a verified release |
| [architecture/overview.md](docs/architecture/overview.md) | Components, constraints, flows |
| [ideal-state/IMPLEMENTATION.md](docs/ideal-state/IMPLEMENTATION.md) | Point-by-point implementation status (P1–P21) |
| [reference/formats.md](docs/reference/formats.md) | Published format registry + conformance vectors |
| [reference/conformance-p20.md](docs/reference/conformance-p20.md) · [conformance-p21.md](docs/reference/conformance-p21.md) | What is claimed, pinned to which evidence |
| [reference/evidence-bundle.md](docs/reference/evidence-bundle.md) | Verify a bundle offline |
| [reference/verification-api.md](docs/reference/verification-api.md) | Mount `/receipts/verify` for third parties |
| [reference/claims-register.md](docs/reference/claims-register.md) | What we must not claim, enforced in CI |
| [security/threat-model.md](docs/security/threat-model.md) | Threats T1–T15 and mutant conditions |
| [LIMITATIONS.md](docs/LIMITATIONS.md) | Full honest ledger of limits |

Operator guides (config, key lifecycle, control plane, erasure
execution, retention) live in the private `agentid-enterprise` module.
The boundary is documented in [reference/licensing.md](docs/reference/licensing.md).

## Contact

- Security issues: super.agent.universe@gmail.com (see [SECURITY.md](SECURITY.md))
- Bugs and feature requests: GitHub issues
- Design critique: open an issue naming the constraint you disagree with

## License

This repository is Apache-2.0 open core. The commercial operator
layer lives in a separate private module under its own license.
Contributions require DCO sign-off.
