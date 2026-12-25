# Workload attestation — binding SPIFFE IDs to verified workloads

A `spiffe://` string in a receipt is only a claim. Attestation makes it a
verified fact by binding it to a credential issued after workload inspection.

## Boundary

```go
type Attestor interface { Attest() (Attestation, error) }
type Attestation struct {
    Method string // dev|spire|mtls|sw-attest, stamped by the attestor
    SPIFFEID, CredentialDigest, TrustDomain, VerifiedAt, ValidUntil, Evidence string
}
```

`CreateDelegation` accepts an `Attestor`, signs the attestation into the
delegation body, and overrides `actor.spiffe_id` with the attested identity.
The validator checks, before any action, every attested hop:

1. attested SPIFFE ID equals the actor's SPIFFE ID;
2. attestation has not expired, and (when `max_attestation_age_seconds` is
   configured) its `verified_at` age is within bounds;
3. credential digest matches the hop actor's `verification_key` under its
   canonical PEM encoding, the exact stored PEM bytes, or raw PKIX DER
   (required when an attestation is present; compile pins the agent key);
   equivalent encodings of one key verify, digests over other encodings of
   that key are denied;
4. its trust domain is in the gate's `trust_domain_allowlist` (production
   also requires a non-empty allowlist whenever an attestation is bound);
5. in production, the attestation method is a production method
   (`spire`/`mtls`/`sw-attest`): dev attestations are refused at startup
   (`WA-E005`), and an unattested or unknown-method production chain still
   starts but is denied at decision time (`WA-E001`/`WA-E003`).

The wrapper additionally binds each attestation (digest + nonce) to the
first delegation that presented it. Validation checks replay read-only for
every attested hop (including intra-chain duplicates); `Act` reserves the
binding set, commits after the receipt is signed but before it is
appended, and releases the reservation on any failure before commit — so
denied calls and signing failures bind nothing; an append failure after
commit burns the binding fail-closed until expiry (no orphan receipt). Presenting the same attestation under a
different delegation is denied (`WA-E004`), while reuse under the same
delegation is idempotent. With `attestation_bindings_file` configured,
committed bindings persist as fsynced JSONL across restarts (expired and
duplicate lines are compacted away at startup); a corrupt bindings file
fails startup — inspect it, truncate a torn final line or remove expired
entries, then restart (deleting the file reopens the replay window until
attestations expire).

Receipts record `actor.attestation_digest`, so audits can distinguish an
attested agent from a self-labeled one.

## Implementations

- `attest.DevAttestor` — local, deterministic, labeled **NOT FOR PRODUCTION**:
  it binds an ID + key for demos and cold clones but verifies no workload.
  It stamps `method=dev`; production gates refuse it at startup.
- `optional/spire` — separate Go module importing `go-spiffe/v2`; its
  `Attestor` fetches an X509-SVID from a SPIRE agent's Workload API, checks
  the expected trust domain, and projects the certificate's public key and
  `NotAfter` into an attestation (`method=spire`). The core module stays
  stdlib-only; this adapter is opt-in and requires a running SPIRE agent.
  **This is the documented production default attestor for SPIRE
  deployments.**
- Software attestor (`sw-attest`, in-core) — `agentid attest issue`
  signs a statement (SPIFFE ID, trust domain, credential digest, nonce,
  verified window) with a configured attestor key; `compile
  --attestation-file` embeds it, and the gate verifies the signature against
  `attestor_keys` in `mcp.json`. This is the binary-reachable production
  attestor when no SPIRE agent is present. mTLS and cloud workload-identity
  attestors are future optional modules, not claimed.

## Limits

Dev attestations assert, they do not verify. SPIRE adapter builds and tests
run in the local tier-3 gate (`scripts/commit-check.sh`); no GitHub Actions
workflow currently exercises `optional/spire`. Legacy pre-P6 attestation
wire form (no `method`/`verified_at`/`nonce` keys) still verifies through
the map round trip, but a legacy digest computed over a non-canonical PEM
or raw DER encoding of the same key still verifies (`CredentialDigestMatches`);
a digest over any other encoding of that key is denied and must be re-issued.
This does not yet provide continuous re-attestation mid-delegation — the
attestation is checked at validation time and expires with its declared
`ValidUntil` (plus the optional `verified_at` max-age). A deployment that
needs attestation must refresh delegations (re-issue) or push fresh tokens
before expiry. The replay registry is per-wrapper in-process unless `attestation_bindings_file`
is configured, in which case committed bindings persist as fsynced JSONL across
restarts (a restart still clears uncommitted reservations; the short attestation
expiry bounds that window). SPIRE issuance remains library-only; for binary-only
deployments use the software attestor above (`agentid attest issue` +
`compile --attestation-file` + gate `attestor_keys`). A deployment may not claim
"attested identity" while running a dev attestor.

## Falsifier

A delegation claiming a SPIFFE ID it was never attested for passes validation,
or an expired/wrong-key attestation is accepted — covered by Go attestation
tests.
