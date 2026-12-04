# Licensing and open-core boundary

`agentid` uses a Stripe-style boundary: the interface layer is permissive and inspectable; the operator layer is commercial source-not-available.

## Open core: Apache-2.0

The following are licensed under [Apache-2.0](../../LICENSE):

- the canonical action envelope, profile and predicate engine;
- delegation issuance and verification primitives;
- receipt format, hash chain and offline verification;
- evidence bundle export and verification;
- the local CLI and the MCP stdio adapter needed to wrap one tool path;
- adapter contracts and the reference adapter implementations currently in this repository;
- documentation and examples needed to run the core.

Reason: platform engineers and security reviewers need to inspect the verifier, receipt format and enforcement path before they will wire a live tool call. A permissive license supports that trust and the product-led motion.

The default build (`go test ./...`, `go build ./cmd/agentid`) contains only Apache-2.0 code. The interface layer includes the receipt format, verifier, envelope, validator, delegation primitives, evidence bundle, MCP proxy, adapter contracts and the CLI commands needed to inspect and verify locally.

## Commercial layer: separate license

Commercial source lives in the separate private module `github.com/rajat397/agentid-enterprise`, not in this repository. It is for operator burden, not for the verifier:

- operator config execution and health commands (read-only validation such as `agentid config check` stays in the open core);
- local key lifecycle, rotation and public-key publishing commands;
- hosted or managed control plane and policy distribution;
- KMS/HSM adapters and rotation automation;
- anchor management service, dashboards and gap alerting;
- erasure and retention connectors for real downstream systems;
- audit export, evidence directory and signer-key directory;
- reconciliation dashboards, OEM/embedded licensing, partner channels and support.

The public CLI contains interface commands only. Enterprise commands are registered by the private module under a written license.

Boundary note: `agentid config check` is an interface command — it verifies operator config files offline without executing operator actions, mutating files, or calling downstream systems. Operator `config`, `health` and `key` execution commands live in the private module; where both are linked, the enterprise `config` handler takes precedence for those verbs.

Shadow mode is selected by `"mode": "shadow"` in the operator config used by `agentid wrap` (there is no `--mode` CLI flag). It changes no gate decision: denied **non-S2-01** trials still execute downstream exactly once, annotated with the would-have-been verdict; **S2-01 consequential-approval failures block downstream even in shadow**. Shadow is a trial wiring for policy comparison, not a bypass and not an operator execution path.

## Contributions

Contributions to the open core are accepted under Apache-2.0 and require a Developer Certificate of Origin sign-off. See [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Trademarks

The Apache-2.0 license does not grant permission to use the `agentid` name or marks for endorsement. Use the name only to describe compatibility or origin.
