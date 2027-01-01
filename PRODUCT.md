# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Product Purpose

`agentid` makes a consequential agent action re-derivable instead of merely logged. It binds a signed, narrow envelope to a tool call, gates execution at a credential-holding enforcement point, and emits receipts an auditor can verify offline without trusting a hosted service. Success: a skeptical visitor can run the CLI, inspect a real receipt, verify a bundle offline, and map a standards claim to its normative source.

## Users

Three audiences, explicitly equal in priority (confirmed by the operator):
- **Developer** integrating an agent harness: needs the shortest path from clone to a verified receipt and a copy-paste adapter setup.
- **Security / standards reviewer**: needs claim → normative source → code, with honest gaps.
- **Auditor / risk buyer**: needs threat model, offline verification, status lists and evidence bundles.

All evaluate under the same condition: they do not want to trust the vendor's word.

## Positioning

The mechanism a neighbour could not copy-paste: the verification path has no hosted service. Delegations and receipts carry ES256 plus ML-DSA-65 signatures; a Go verifier checks the math offline from a portable bundle. Authority is issued as a signed, narrowing delegation and enforced at a credential-holding PEP, not inferred from a prompt. Every standards claim is checked against normative text with the audit trail of corrections published.

## Operating Context

Local CLI (`go run ./cmd/agentid ...`), Go 1.27 standard-library core with no external Go modules, an MCP stdio wrapper holding downstream credentials, Python adapters for LangChain/LangGraph, Google ADK, CrewAI, Semantic Kernel, AutoGen, OpenAI Agents SDK and n8n, plus a Claude Code `PreToolUse` hook. Reference docs, threat model, standards matrix and hardening report live in the repository. The public playground is deployed to GitHub Pages from `playground/` with CLI outputs regenerated at build time.

## Capabilities and Constraints

- Signed action envelopes; seven typed predicates, budgets, stage ceilings, provenance taint; deny-overrides with implicit deny.
- Hash-chained receipts, status lists, anchors, OTel correlation, offline evidence bundles; `VerifyArchive`, `IsTombstoned`, `DetectAnchorGaps` public.
- Open-core early access: Apache-2.0 interface; commercial operator layer by separate written license. No hosted verification path.
- Hard boundary for this build: preserve every factual claim, generated capture marker, section anchor and URL. Copy, layout and motion may change.
- Operator signoff 2027-01-01 (D1): the preservation boundary above is superseded for cage copy + section cuts — the cage is now described as shipped (S0–S7) with its residuals inline and a frozen local capture; every other claim, marker and anchor above still binds.
- Operator signoff 2027-01-01 (landing v3): hero repositioned to master-keys pain ("Your agents hold your master keys."); v2 frozen at `versions/v2/`; preservation boundary otherwise unchanged. (superseded by v3 final below)
- Operator resolved the count discrepancy: the page says "9 harnesses, 8 adapters, one CLI core" (nine entry points including the Claude Code hook; eight adapter modules, with SK/AutoGen sharing one docs row). README is unchanged. (superseded by v3 final below)
- Not claimed: certified product, tamper-proof storage, customer names, pricing, testimonials or benchmarks. None may be invented.

## Brand Commitments

Name `agentid` (lowercase, `id` accented in the mark). Voice: "evidence, not adjectives" — precise, technical, no hype. Tagline: "Every serious agent needs scoped authority, not master keys." Legal posture: Apache-2.0 core, commercial operator layer by contact. No vendor service in the verification path.

## Evidence on Hand

- `README.md`: product description, quickstart, adapter table, standards and limits.
- `docs/reference/standards-matrix.md`, `docs/reference/verification-log.md`, `docs/security/threat-model.md`, `docs/reference/hardening.md`.
- `playground/index.html` generated capture markers: `HERO_INSTALL`, `TRY_BREW`, `QUICKSTART_CAPTURE`, `QS_VERIFY_CAPTURE`, `SECOND_VERIFIER_CAPTURE`, `INSTALLER_CAPTURE`; preserved by `scripts/sync-playground-captures.sh`
- Live CLI demo output and full guided-journey data are regenerated on deploy by `.github/workflows/pages.yml`.
- Absent and must not be fabricated: customers, testimonials, pricing, production deployment claims, physical product photography.

## Product Principles

1. Re-derivable beats asserted: show the artifact and the check, not the adjective.
2. The boundary holds the credentials; the agent never does.
3. Authority only narrows; a denial is a first-class, receipted outcome.
4. Honest limits are part of credibility, not fine print.
5. Three audiences get equal, direct routes into the same evidence.

## Accessibility & Inclusion

Working constraint carried by the existing code and tests: visible keyboard focus, semantic tabs and live regions, `prefers-reduced-motion` support, readable reflow at 375/768/1440, text contrast at WCAG AA. No product-specific user requirement was stated by the operator.
