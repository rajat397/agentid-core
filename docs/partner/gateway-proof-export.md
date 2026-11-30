# Gateway proof/export contract

**Status: internal draft for partner review**; not published, not sent, and no partnership implied. External sharing requires explicit operator consent.

## Purpose

A gateway or agent-platform vendor can embed `agentid` evidence without replacing its control plane or depending on a hosted verifier. This document is the review surface for that integration, not a commercial offer.

Gateway partnership is **one distribution channel** alongside direct pilots. The primary motion remains product-led local download, with sales-assisted paid pilots after activation.

## Boundary

Gateway owns UX, routing, customer accounts and its control plane. `agentid` exports deterministic policy validation, signed receipts, portable evidence and offline verification. The public core is sufficient for local integration review; production operator functions live in the private `agentid-enterprise` layer.

Authority fields (`action`, `system`, `resource_type`, `stage`, `provenance`, `sensitivity_tier`, `budget_key`) come from **operator config**. Agent-supplied authority is discarded. No credential values appear in manifests, receipts, traces or test output; manifests name environment variables only.

## Public surfaces a partner can integrate

- `agentid wrap` MCP stdio PEP: holds downstream credentials, validates before execution, mints allow/deny receipts.
- Adapter manifest contract in `agent-identity/docs/INTEGRATION-NETWORK-DESIGN.md`: one consequential tool path, eight required scenarios, no vendor credentials in tests.
- Evidence bundle format `agentid-evidence/v1`: receipts, delegations, profile, anchors, status tokens, signer keys and manifest.
- `agentid evidence export` and `agentid evidence verify` for offline bundle creation and verification.
- Caller-owned HTTP endpoints `/v1/keys` and `/receipts/verify` for third-party verification without SDK, account or callback to `agentid` infrastructure.
- W5 schema-drift denial: approval binds the action envelope and tool schema/manifest digests; a changed schema is denied before downstream credential use.

## Required partner scenarios

Every integration must be able to reproduce:

1. allow with canonical action and receipt id on the result;
2. over-cap denial with zero downstream calls;
3. wrong-audience denial before credential use;
4. revoked identity denial before credential use;
5. injected tool output cannot override operator mapping;
6. schema drift after approval denied before credential use;
7. offline verification of the evidence bundle;
8. credential hygiene across manifest, receipt, trace and test output.

## Integration sequence

1. Identify one consequential tool path with a named owner and failure story.
2. Publish a credential-free adapter manifest using the public core shape.
3. Record tool schema and digest; reject unrecognized or oversized arguments.
4. Run the eight scenarios without real credentials.
5. Wire one path in shadow mode; collect receipts and deny reasons.
6. Switch to enforce only after operator review.
7. Export a verification bundle and verify offline.

## Claims we do not make

This artifact claims no certification, no hosted SaaS, no trusted third party, no signed partnership, no external publication, no paid production validation, no IAM replacement, no agent runtime, and no guarantee that a gateway cannot absorb receipts as table stakes. It makes no privacy custody, WORM, availability SLO or latency SLA claim.

## Falsifier

The differentiation fails if a gateway already provides portable offline evidence that survives export and can prove schema drift after approval without `agentid`. It also fails if a reviewer needs `agentid` infrastructure to verify a bundle, or if an agent-supplied authority field can override operator config.
