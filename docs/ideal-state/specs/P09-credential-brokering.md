<!-- Normative spec P9. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P9. Credentials are brokered just in time

**Rev 2026-12-22:** per-action consumption is required under every lease (session leases never substitute) with release on lease failure; R01 is the canonical no-secret rule; the SHOULD R11 has its §8 vector row (adversarial review findings 13, 20, 21).

**Rev 2026-12-22 (round 2):** `Lease` is the canonical definition; P4 §3 cross-references it instead of redeclaring it (re-review N2).

**Rev 2026-12-22 (round 3):** Q-E007 covers both binding kinds: envelope digest for a per-call lease, session id for a session-bound lease (pass-3 P3-14).

**Rev 2026-12-26 (P9-A):** implemented canonical Lease (binding envelope|session, issued_at, TTL, revoked_at, scopes), TTL clamping by mandate session scope + downstream max, lease-before-consume ordering (`not_executed` + approval untouched on lease failure), per-tool fallback policy (deny default, declared `static_key` retry recorded), secret redaction on downstream bodies, lease evidence (`lease_id`) in downstream receipts, executor-shape reporting in coverage, and broker-secret/status compile wiring.

**Impact:** core. **Invariants touched:** I5.

## P9.1 Scope and conformance target

This point governs credential custody and lease issuance: where secrets live, what a lease may authorize, how it is bounded and revoked, and what is recorded. It does not govern the decision itself (P10/P11) or the coverage grade (P8).

Conformers: the **broker** (secret providers, lease manager, executor), **downstream adapters**, and the **evidence plane** (lease records).

## P9.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P9-R01 | MUST | The broker MUST hold every downstream credential; the agent process MUST NOT receive the secret in any form (env, file, fd, argv). This is the canonical statement of the rule; P8-R03 cross-references it. | I5 | T-P9-R01 | §D P9 §4 |
| P9-R02 | MUST | No lease MUST be issued and no downstream connection opened for a deny. Every downstream effect under a lease MUST be preceded by a fresh allow and the per-action consumption in P12-R01 (approval id, nonce, budget token); a session lease never substitutes for that consumption. If lease issuance fails after an allow, the consumption token MUST be released. | I5 | T-P9-R02 | §D P9 §4 |
| P9-R03 | MUST | Lease scopes MUST be a subset of the envelope's authorized permission; a lease for action A MUST NOT execute action B. | I5 | T-P9-R03 | §D P9 §4 |
| P9-R04 | MUST | Lease TTL MUST be ≤ min(mandate session scope, downstream max TTL); revocation MUST stop the next call bounded by TTL. | I5 | T-P9-R04 | §D P9 §4 |
| P9-R05 | MUST | For static-key-only downstreams the broker MUST hold the key and execute or inject; the documentation MUST NOT claim the downstream enforces scope when it cannot. | I5 | T-P9-R05 | §D P9 §2, §A.5 C5 |
| P9-R06 | MUST | Every lease issue and revocation MUST be recorded in the evidence plane with the envelope digest (lease id or digest; never the secret). | I6 | T-P9-R06 | §D P9 §4 |
| P9-R07 | MUST | A provider/vault failure MUST deny consequential; a lease failure after an allow MUST return `not_executed` with no downstream call. | I7 | T-P9-R07 | §D P9 §5 |
| P9-R08 | MUST | When a downstream rejects the scoped credential, the declared per-system fallback policy applies and the broker MUST NOT silently broaden to a static key. | I7 | T-P9-R08 | §D P9 §5 |
| P9-R09 | MUST | Secrets MUST NOT be written to logs, receipts, or argv; a redaction test MUST fail any broker log containing a secret value. | I5 | T-P9-R09 | §D P9 §6 |
| P9-R10 | MUST | Leases MUST be revocable by lease id and by system kill switch, and MUST NOT outlive the mandate's session scope. | I5 | T-P9-R10 | §D P9 §4 |
| P9-R11 | SHOULD | The broker SHOULD prefer the executor shape (broker makes the downstream call) over lease injection wherever the downstream permits it. | I5 | T-P9-R11 | §D P9 §3 |

## P9.3 Data model

```text
SecretProvider (env | file | command | vault | aws | gcp | chain): Resolve(ctx, name) -> Secret
CredentialCapability { system, supports []{scoped_token, oauth_exchange, static_key}, min_ttl, max_ttl }
Lease { id REQUIRED, system REQUIRED, scopes []string REQUIRED, binding REQUIRED (envelope digest | session id), issued_at REQUIRED, ttl REQUIRED, revoked_at *time OPTIONAL }
      // canonical definition of Lease; P4 §3 applies its expiry/revocation lifecycle rules and does not redeclare it
LeaseManager { Issue(ctx, subject, action, scopes, ttl) -> Lease  // only after Allow
               Revoke(lease_id); RevokeSystem(system) }
Executor { Execute(ctx, envelope, lease) -> DownstreamResult }
```

Provider ladder resolves secrets; `broker_dir` persists lease metadata and revocations, **never secrets**.

## P9.4 State machines

Lease: `requested → issued` (requires an allow and a reservation) `→ active → (expired | revoked)`; `issued` without a binding is invalid. A lease can never move `revoked → active`. System kill: `active → system_revoked` invalidates all leases for that system. Unknown state denies.

## P9.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `Q-E001` | provider/vault down | deny consequential |
| `Q-E002` | lease issuance failed after allow | `not_executed`; no downstream call |
| `Q-E003` | downstream rejects scoped credential | declared fallback only; never broaden silently |
| `Q-E004` | lease scope exceeded | deny; revoke lease |
| `Q-E005` | lease expired | deny; re-request |
| `Q-E006` | redaction failure (secret in log) | treat as incident; fail the test/run |
| `Q-E007` | binding mismatch: envelope digest for a per-call lease, session id for a session-bound lease | deny |

No error maps to allow.

## P9.6 Security considerations

Mitigated: credential exfiltration from the agent, confused-deputy lease reuse, secret leakage into logs/receipts/argv, provider compromise (bounded by TTL and kill switch). Not mitigated: broker memory compromise (P19), a downstream that accepts the same static key from a non-brokered path (P8 grade), and downstream-side logging of the secret (outside our boundary - stated).

## P9.7 Privacy considerations

Secrets are never written to evidence. Receipts carry lease id/digest. Provider names and systems may be sensitive operational data; treat as confidential. Secret values MUST NOT appear in crash dumps: the broker SHOULD minimize secret lifetime in memory (target).

## P9.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Compromised agent inspects env/files/fds; finds nothing. | A path that injects the secret into the child env fails. | Secret in argv is detected by the redaction test. |
| R02 | Allow issues a lease; call succeeds. | Deny issues no lease and opens no connection: assert the mock downstream's connection count is zero. | A deny followed by a retried request cannot reuse a pre-opened connection; a session lease reused for a second action without fresh consumption is denied; a failed lease issuance releases the consumption token. |
| R03 | Lease for A executes A. | Lease for A cannot execute B. | A lease whose scope string is a prefix/superstring trick (`delete` vs `delete_all`) cannot execute the other. |
| R04 | TTL is min(session, downstream). | A lease TTL longer than session scope is refused. | Revocation during an in-flight call: next call denied within TTL. |
| R05 | Static-key downstream: broker injects; agent sees nothing. | A claim that the downstream enforced scope fails documentation review (P21 test). | Agent env containing the same static key ⇒ refused/uncovered (ties to P8 NC1). |
| R06 | Each issue/revoke has an evidence record with envelope digest. | Missing record fails. | Record containing the secret fails the redaction test. |
| R07 | Provider down ⇒ deny with receipt. | A provider-down path that allows fails. | Lease failure after allow yields `not_executed`, never a `succeeded` receipt. |
| R08 | Declared fallback applies. | Silent switch to a broader static key fails. | Fallback cannot escalate scope beyond the envelope. |
| R09 | Logs redacted. | A log with the secret fails. | Error paths and panic output are also scanned. |
| R10 | Revoke by id stops the next call; system kill stops all. | A revoked lease still active fails. | Re-enable after system kill requires authority and a receipt; old leases stay dead. |
| R11 | Executor shape selected where the downstream permits; the broker makes the call. | Lease injection chosen where the executor shape is available is reported as a deviation, not silently. | A downstream declaring only static_key falls back to injection with the custody rule (R05) intact. |

## P9.9 Conformance profile

`agentid-conformance/P9/v1-core`: P9-R01..R10. `v1-full`: adds R11. A deployment may claim "credential custody" only with R01/R02/R09 passing; otherwise the wording is "secrets held by the wrapper".

## P9.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P9-R01 | `shipped` | Broker/gate holds credentials; executor path never exposes them; wrap scrub + response redaction falsified (compromised-agent env inspection finds nothing on brokered paths). |
| P9-R02 | `shipped` | Deny issues no lease and opens no connection (falsified); per-call leases bind the envelope digest, session leases bind the session id (Q-E007; the deprecated legacy-bound Issue/SecretFor API resolves by scope check only and is excluded from this claim — the gate never uses it); lease failure after allow leaves the approval unconsumed and budget released (`not_executed`). |
| P9-R03 | `shipped` | Exact-match scope checks (no prefix tricks); binding mismatch denies Q-E007. |
| P9-R04 | `partial` | TTL clamps to min(requested, mandate session-scope cap, broker MaxTTL, per-tool downstream max). Limits: downstream max TTL is operator-declared per tool; mandate scope caps are coded classes (per_call 1m/session 5m/task 1h), not per-mandate durations. |
| P9-R05 | `shipped` | Static-key custody via broker/gate execution or injection-at-call-time; docs state broker-side enforcement only (`docs/reference/coverage-evidence.md`, this spec). |
| P9-R06 | `shipped` | Lease issue/revoke persisted in `broker_dir` metadata (never secrets) with binding/issued/TTL/revoked_at; persistence failures surface (issue/revoke fail closed, corrupt store refuses startup); in-memory-only brokers (no `broker_dir`) lose evidence on restart; downstream receipts carry `lease_id` (+ `fallback` when used). |
| P9-R07 | `shipped` | Provider/lease failure after allow -> `not_executed` receipt, zero downstream hits (falsified). |
| P9-R08 | `shipped` | Per-tool `fallback_policy` (deny default; declared `static_key` retries once with the distinct `static_credential_env` slot resolved through the provider ladder (loader requires the distinct slot for this policy; refused at load/construction when identical to the scoped credential slot (runtime equality skip remains as defense; file configs cannot set Connector, so the connector-tool refusal is construction-only)) and records `fallback:static_key`, including on failure (`static_key_failed`)); never silently broadens (falsified both branches). |
| P9-R09 | `shipped` | `RedactSecrets` (len>=4 floor: shorter strings are not credential material) on downstream bodies incl. connector refresh tokens; receipts and broker persistence contain no secret values (falsifier scans receipts + agent-visible response). |
| P9-R10 | `shipped` | Revoke by lease id and `RevokeSystem` both stop the next call (falsified); revocation is terminal and persisted; TTL/session-scope bounds prevent outliving scope. |
| P9-R11 | `partial` | Executor shape is the gate's HTTP path and coverage reports `shape: executor|child-forward`; a deviation *report* beyond the shape field (alerting when injection is chosen where executor exists) is not built. |

## P9.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Lease granularity per-call vs per-session (default per-call). | Broker | Roadmap step 3. |
| 2 | Does the broker act as an OAuth token-exchange endpoint (RFC 8693) or only a secret holder? | Broker/standards | Interop review (P20). |
| 3 | How is "the downstream actually enforced the scope" verified when it cannot? (Today: it cannot; broker-side only.) | Broker/security | Downstream capability matrix. |
| 4 | Are leases sender-constrained (DPoP/mTLS) in V1 or later? | Broker | Downstream support survey. |

---
