# G6 / G8 scope cuts with reasons

**Status:** formally deferred, not silently omitted. Both tasks require
a product decision (external root-of-authority contract; signed intent
schema) that a pre-revenue self-hosted binary cannot unilaterally make.

## T26 — authority assertion / root-delegator entitlement

**Deferred.** The delegation chain proves narrowing from a caller-pinned
root key; it does not prove the root was entitled to delegate the action
in an external organization. Reason: that entitlement lives in the
customer's IdP/HR/PKI, not in `agentid`; inventing an artifact would be a
false claim of authority. No external issuer/AS is shipped (deferred by
boundary). Revisit when a named buyer supplies an authority source.
Evidence of current scope: `internal/agentid/delegation.go`,
`validator.go`, `docs/reference/key-chain.md`.

## T28 — signed intent / flight plan + context tag + SBOM-as-metadata

**Deferred.** `intent.go` exists but is not a signed end-user intent
artifact; `SBOM` rides the container image build path (signed attestation
by digest) and is not standalone metadata in receipts. Reason: a signed
intent schema requires a producer contract (which agent, which UI, what
signer) that would be invented here; SBOM-in-receipt would inflate every
receipt without a consumer. Revisit with a named integration.
Evidence: `docs/reference/releases.md` (SBOM/provenance), `intent.go`,
`docs/reference/decision-semantics.md` (obligations).

## Falsifier

Either deferred item claimed shipped, or omitted without this reason —
`scope_cuts_test.go`; claims register blocks invented authority claims.
