# Upgrading agentid

**Status:** current for config schema `v1` and release artifacts `v*`.

## Compatibility matrix

| agentid release | Config schema | Container tag | Upgrade note |
|---|---|---|---|
| v0.x | legacy JSON | v0.x | Config without `version` and `mode` is normalized to `v1` and `enforce`. |
| v0.3.0 | v1 | v0.3.0 | Hook surfaces default to **mapped-or-deny** (breaking behavior; `allow_unmapped` is the explicit legacy opt-in). New optional config fields (broker providers, evidence sinks, approvals, OIDC, KMS/command signers) default to the previous behavior when unset. |
| v0.4.0 | v1 | v0.4.0 | Additive: pack build/verify/apply, control-plane pack client, classify propose/sign/apply, 10-harness import matrix, optional PKCS#11 helper. No changed defaults; existing configs load unchanged. |
| v1.x | v1 | v1.x | Stable operator config and signed release artifacts. |
| future minor | v1 | compatible | Config migrations must be added here before release. |

## Unreleased: P4 authority-lifecycle status contract

These changes are on `main` after the P4 implementation and are breaking where noted:

- `BuildStatusToken` takes a monotonic `version uint64` (`>= 1`). Every status-token verification path now rejects a token without a `version` claim, including stateless and archived/offline verification; pre-version archived bundles will report `LC-E003` until their status tokens are re-issued with a version.
- A delegation `status_list` must carry both `uri` and `idx`; the live lookup binds the status token `sub` to the hop's `status_list.uri` and fails closed on mismatch or an empty URI.
- `compile` attaches a `status_list` reference to the compiled delegation and writes `status.token` and `status-keys.json`. The generated token inherits the profile `max_status_age` (default 60s): refresh it by pull or by pushing a signed token to the authenticated `POST /status/push` endpoint. A stale startup token no longer prevents loading; the gate starts and denies status-dependent consequential calls until a fresh token is delivered.
- `mcp.json` (or the matching `compile` flags) must provide `lifecycle_trusted_keys` (path to a JSON file mapping kid -> public PEM) whenever `kill_switch_dir`, `break_glass_dir` or `recertification_dir` is configured. Lifecycle operations are available under `agentid lifecycle ...`.
- `MCPWrapper.RevocationBound()` returns 0 (unbounded sentinel) when no bundle TTL is declared.
- `NewMCPHandler` and `MCPStreamableHTTPGateway` fail closed (HTTP 503) for non-`/healthz` routes when no bearer auth token is configured.

## Unreleased: P5 role separation changes

- Approval HTTP endpoints no longer accept the MCP client bearer token. Configure a separate approval credential with `approval_auth_token_env` in `mcp.json` (or `mcp-serve --approval-auth-token-env NAME`), or use OIDC/HMAC. With none configured the approval endpoints return 503 (fail closed).
- `mcp-serve` and the approval endpoints: the agent that can call tools can no longer approve its own requests.
- `compile` refuses `require_approval` rules without an `amount_above` threshold (it previously dropped them silently), and compiled delegations now carry `actor.verification_key` (the agent's public key) so approvals signed with the agent key are rejected.
- `require_approval` rules with `amount_above` now sign `approver_role` (and `dual` when set) into the `cosign_above` predicate; configure approver roles through the pinned `approver_registry_source` or `trusted_approver_roles`, and keys through `trusted_approver_keys` or `public_key` registry entries.

## Unreleased: P8 coverage evidence flags

- `doctor coverage --egress-evidence` / `--os-evidence` plain digest strings were removed (breaking): G3/G4 evidence now comes only from real artifact files via `--egress-evidence-file` / `--os-evidence-file`, whose contents are digested and bound into the report. Scripts passing plain digests must switch to evidence files.
- Shadow mode now requires `shadow_expires_at` at gate construction (RFC3339); configs without it are refused (NB-E006) instead of running unbounded trials.

## Unreleased: P7 approval binding changes

- Legacy amount-only approvals (no `envelope_digest`) no longer satisfy `cosign_above` by default. Library/direct callers that still mint amount-only approvals must either bind `envelope_digest` (recommended) or explicitly set `AllowLegacyAmountApproval` (the shipped quickstart demo and frozen legacy vectors do). Approvals carrying a `mandate_head` are also enforced on the `cosign_untrusted` branch.
- Compiled `dual: true` approval rules now require two distinct approvers at use time; a single approval is held pending (HTTP/OIDC/Slack reviews complete it with a second distinct subject).

## Unreleased: P6 attested identity changes

- Attestations carry `method`, `verified_at` and `nonce` (all omitted for legacy attestations). `compile` output now includes them via the dev attestor. Canonical JSON now honors `omitempty`. Credential digests are accepted in canonical-PEM, exact-stored-PEM and raw-DER encodings of the pinned key; a digest over any other encoding of that key is denied and must be re-issued. Attested hops must carry `actor.verification_key`.
- Production gates (`fleet: production`) refuse to start when any delegation carries a dev attestation (`WA-E005`). Use the SPIRE adapter (`optional/spire`) or another real attestor in production, and set `trust_domain_allowlist` in `mcp.json` to pin the accepted trust domains.
- New optional `mcp.json` fields: `trust_domain_allowlist`, `require_attestation`, `max_attestation_age_seconds`, `attestation_bindings_file` (persists replay bindings across restarts), `attestor_keys` (sw-attest verifier keys).
- The wrapper binds each attestation (digest+nonce) to the first delegation that presented it; reusing one attestation under a different delegation is denied (`WA-E004`).
- Production attestation without SPIRE: issue one with `agentid attest issue --key <attestor.pem> ...` and embed it with `compile --attestation-file <attestation.json>`; configure the attestor public key under `attestor_keys` on the gate. Legacy credential digests over the exact stored PEM bytes or raw DER of the same key still verify; digests over other encodings must be re-issued.

## Upgrade procedure

1. Verify the target release by signature and SHA-256 before deploying.
2. Record the currently deployed version, image digest and config hash.
3. Back up signer keys, delegation files and receipt ledgers.
4. If using the commercial operator layer, validate operator config in the licensed `agentid-enterprise` module.
5. Start the new version in `shadow` mode and observe proposed verdicts.
6. Switch to `enforce` only after the shadow receipts match expectations.
7. Keep the previous binary or container digest available until the new version is verified in production.

## Verify before rollback

A rollback target must also be verified. Always verify the digest or signature before rollback. Do not roll back to an unverified digest or unsigned binary.

## Rollback

1. Stop routing new tool calls through the new gate instance.
2. Redeploy the previous verified binary or container digest.
3. Restore the previous config and signer keys if key state changed.
4. Confirm `agentid version` and, for commercial deployments, operator health in the licensed `agentid-enterprise` module.
5. Verify that new receipts use a key still present in the published key set.
6. Record the rollback reason in the incident log.
