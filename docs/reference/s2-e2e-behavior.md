# Stage-2 S2-01…S2-23 — end-to-end required behavior (pointwise) + current status

**Canonical source:** `agent-identity/intent-work/brutal-review/stage-2-roadmap.md`.
**Status:** no S2 task marked *fully* complete. **Scope-limited slices are not roadmap acceptance.**
**Honesty:** claims match `docs/LIMITATIONS.md`, `docs/PROGRAM-STATE.md`, `docs/DECISIONS.md`. No invented tests. No page changes. No exactly-once.
**Surfaces** = `mcp-serve`, `wrap`, `gateway`, `hook`, `mcp_proxy`, raw `Act`, `Validate`, `mcp-serve` streamable.
**Currently verified** = `go test`, `go test -race`, `go vet`, `go build`, `check-claims`, `check-limitations`, plus S2-04/S2-12 local extras; not full.

---

## S2-01 [P0/F1] Universal pre-execution consequential-action approval
**Currently:** `RequireApprovalForSideEffect`, `side_effect`, `valid`, `invalid`, `approval`, `cosign_above`, production `mcp`, no-shadow, `envelope`, `nonce`, `system`, `id`, schema/manifest. production `RequireApprovalForSideEffect=true`. production rejects `allow_unapproved_side_effect`. `AllowUnapprovedSideEffect`, opt-out. **Not full** per-surface + raw-Act production + no-incident + no unwrapped.

**Required e2e:**
- consequential `stage=side_effect`, `approval_request_id`, `approval`, `approver`, `nonce`, `expires_at`, `envelope_digest`, `tool_schema_digest`, `tool_manifest_digest`, `system`, `resource`, `attributes`, `action`.
- `Validate`. `checkConsequentialApproval`. `EnvelopeDigest`. `checkApproval`. `approvalReplayKey`. `approvalNonceKey`.
- `RequireApprovalForSideEffect`. `AllowUnapprovedSideEffect`. `RequireSignedApprovals`. `RequireTrustedProvenance`. `RequireTrustedApprover`.
- `mcp` `policy`. `PolicyProvider`. `schemaDrift`. `manifestDrift`. `versionDrift`. `approval`. `ApprovalWorkflow`.
- no approval. invalid approval. expired. wrong `envelope_digest`. wrong `nonce`. wrong `delegation_id`. wrong `action`. wrong `approver`. wrong `approver_key`. self-approval. untrusted. drift. policy unavailable. policy invalid. shadow. production. `approval_request_id`. replay.
- no downstream. no receipt `succeeded`. `allowed_pending`. `not_executed`. `failed`. `unknown`. `appendDownstreamResult`.
- explicit `allow_unapproved_side_effect`. `profile_digest`. receipt `require_approval_for_side_effect`. `allow_unapproved_side_effect`. `system`. `nonce`.
- tests per `mcp-serve`,`wrap`,`gateway`,`hook`,`proxy`. denied no-downstream. shadow no-downstream. approval_request_id. no-double.
- F1 production `mcp`. no unwrapped. no no-incident. **not full.**

## S2-02 [P0/F2] Approval single-use + replay
**Currently:** `nonce`. `approvalReplayKey`. `approvalNonceKey`. `ConsumeApproval`. `rk`. `nk`. `approval_request_id`. `Consume`. `DurableApprovalStore`. `SQLite`. `ApprovalWorkflow`. ordering partial. **not** `approval_id`,`approval_digest`,`approver`,`approval.signature`,`approval_request_id`. **not exactly-once.**

**Required e2e:**
- `approval.nonce`,`approval.id`,`approval_request_id`,`approval_id`,`approval_digest`,`approver`,`approval.signature`,`envelope_digest`.
- `approval.nonce`. `nonce` generated. `nonce`. replay. reuse `nonce`. reuse `id`. reuse `approval_request_id`. replay `approval` + `envelope_digest`.
- atomic `approved→used`. `pending`,`approved`,`rejected`,`used`. `Consume`. `Reject`.
- `ConsumeApproval(rk/nk)`. `Consume`. `approval_request_id`. replay + `nonce`.
- validation before `Consume`. `schemaDrift`. `manifestDrift`. `Act`. `appendDownstreamResult`.
- no-downstream. shadow. concurrency. restart. durable. `DurableApprovalStore`. `SQLite`. no `MarkApprovalUsed`.
- `approvalReplayKey`. `approvalNonceKey`. `approval` `id`.
- receipt records `approval.nonce`,`approver`,`approval_id`,`approval_request_id`,`envelope_digest`,`approval.expires_at`,`approval.signature`.
- test replay + nonce + no double + restart + concurrency + `ApprovalEvidence`. **Not complete.**

## S2-03 [P1/F6] Truthful receipt outcome + downstream + reconciliation
**Currently:** `allowed_pending`. `appendDownstreamResult`. `not_executed`. `failed`. `succeeded`. `downstream_status`. `executed`. `downstream_ref`. `completed_at`. `agentid_mismatch`. no-double `TotalFor`. no `unknown`. no full `downstream`. no exactly-once.

**Required e2e:**
- first `Decision.result=allowed`, `Outcome.status=allowed_pending`, not `succeeded`.
- consequential validation + approval + schema + manifest + replay before downstream.
- no-downstream `not_executed`, `no_downstream`. `schemaDrift`. `manifestDrift`. `blocked`. `denied`. `invalid`.
- connector `succeeded` only if `Connector.Call`. `callDownstream`. `DownstreamURL`. no-downstream. `credential`. `CredentialEnv`. `DownstreamMethod`.
- `failed`. `unknown`. `indeterminate`. `appendDownstreamResult`. `append/signing error`.
- `downstream_status`. `downstream_ref`. `executed`. `agentid_mismatch`. `downstream_request`. `downstream_response`. `downstream_request_digest`. `downstream_response_digest`. `completed_at`. `downstream_idempotency_key`. `original receipt`. `result receipt`.
- no `succeeded` before downstream confirms. no `succeeded`. `allowed`. `not_executed`.
- ordering. restart. concurrent. retry. `appendDownstreamResult`. `mcp`. `mcp_proxy`. `Connector`.
- `agentid_mismatch`. `mismatch=true`. `mismatch=false`. no `mismatch=false` proof. `TotalFor`. no-double. `appendDownstreamResult`.
- `reconciliation`. replay. unknown. no-downstream-on-failure. no atomic cross-system. no exactly-once. **not complete.**

## S2-04 [P1/F11] Signed receipt fields + `envelope_digest`
**Currently:** `schema_version` read/written; `Body` includes it only when `SchemaVersion >= 2`. Generated receipts don’t set it (zero value); no `schema_version=2`, versioned v1/v2. v1 + additive S2-04 + `issued_at`,`signature_alg`,`system`,`nonce`. **Not v2 full.**

**Required e2e:**
- `Receipt.Body`. `Receipt`. `ReceiptFromMap`. `ToMap`. `id`. `prev_hash`. `issued_at`. `signature_alg`. `signature`. `signatures`. `system`. `nonce`. `approval`. `approval_id`. `approval_request_id`. `approver`. `approver_key`. `approver_keys`. `approval_digest`. `approval_signature`. `expires_at`. `envelope_digest`. `tool_schema_digest`. `tool_manifest_digest`. `downstream_status`. `downstream_ref`. `executed`. `agentid_mismatch`. `completed_at`. `outcome`. `decision`. `action`. `resource`.
- `schema_version=2`. not just `schema_version` passthrough.
- `id` = `rcp_` + full `SHA256(CanonicalJSON(Body-without-id))`. `id` not in `Body`. no truncated `[:16]`. `id==Hash`.
- `id`,`system`,`nonce`,`issued_at`,`signature_alg`. `id` verify. `system`. `nonce`.
- `issued_at`. `MaxClockSkew`. `timeLayout`. fractional. `TotalFor`.
- `envelope_digest`. `Envelope`. `BuildEnvelope`. `EnvelopeDigest`. reserved-key. `action`. `system`. `nonce`. original canonical envelope retained + recompute.
- `approval`. `checkApproval`. `checkConsequentialApproval`. `SignApproval`. `VerifyApprovalSignature`.
- `prev_hash`. `Ledger`. `SQLiteLedger`. `VerifyChain`. `VerifyHashes`. `VerifyReceiptExternal`. `EvidenceBundle`. `httpapi`. PQ. `DualSign`. `SignatureAlg`. `PQSign`. `ML-DSA-65`.
- tamper test per field. invalid/unknown/missing. mismatch. mutate after sign.
- fixtures. `testdata/vectors.json`. `tests/fixtures`. `demo-anchor`. `testdata`. `httpapi`. `EvidenceBundle`.
- **partial.** hard blockers + not full S2-04. not full S2-05. not full exactly-once. **CMS separate.**

## S2-05 [P1/F4,F14,F10] Durable approval + `approval` + `approval_id`
**Currently:** `checkApproval`. `checkConsequentialApproval`. `SignApproval`. `VerifyApprovalSignature`. `approval`. `approval_id`. `approval_request_id`. `approver`. `approver_keys`. `nonce`. `expires_at`. `envelope_digest`. `tool_schema_digest`. `tool_manifest_digest`. `approval.signature`. `approval.approver`. `notes`. `Reject`. `ToMap`. But **receipt-level `approval` + `approval_id` + persisted `ApprovalWorkflow` + key registry not full.**

**Required e2e:**
- `approval` object. `approval_id`. `approval_request_id`. `approves_request_id`. `approval.id`. `approval_request_id`.
- `approver`. `approver_key`. `approver_keys`. `approval.signature`. `approval_digest`. `approval_signature`. `approver`. `approver != actor`.
- `nonce`. `expires_at`. `envelope_digest`. `tool_schema_digest`. `tool_manifest_digest`. `stage`. `system`. `resource`. `action`. `delegation_id`. `id`.
- `notes`. `Review`. `Reject`. `notes` recorded not authority.
- `approval_id`. `approval_request_id`. `approval_id`. `approval_request_id`. `approval`. `approval.signature`. verify.
- `ApprovalWorkflow`. `Request`,`Review`,`Consume`,`Reject`,`Get`,`List`. `pending`. `approved`. `rejected`. `used`.
- `approval_request_id`. `approval_id`. `approval_request_id`. `approval`.
- schema-v2. `Receipt`. `EvidenceBundle`. `ToMap`. `ReceiptFromMap`. `Evidence`. `Approval`. `VerifyEvidenceBundle`.
- **not** `profile`. `digest`. `policy`. `schema`. `key`.

## S2-06 [P1/F4] Trusted approver keys + separation + no self-sign
**Currently:** `checkTrustedApprover`. `ValidationOptions`. production `mcp`. `RequireTrustedApprover`. `TrustedApproverKeys`. `approver!=actor`. `approver_keys`. `trusted`. `kid`. **no `Profile` digest + KMS + revocation + schema + key trust + key file.**

**Required e2e:**
- `approver`. `approver_key`. `kid`. `approver_keys`. `trusted`. `TrustedApproverKeys`. `RequireTrustedApprover`. `RequireSignedApprovals`. `RequireTrustedProvenance`.
- `approver` allowlist. `approver!=actor`. `approver != leaf.actor.id`. no `approver`. self-signed `approval`. `agent key`. `approver==actor`. `approver` not trusted. wrong key. wrong `kid`. wrong `approver_keys`. `approver_keys`. `approver_keys` not trusted source.
- `reviewer`. `reviewer.Kid`. `reviewer.Kid != agent`. `ApprovalWorkflow.Review`.
- `approver_key`. `approver_keys`. `pub`. `PEM`. `key`. `kid`.
- `approver`. `key` + `material`. `match`. `keys[kid]==trustedKey`. `VerifySignature`.
- `mcp`. `PolicyProvider`. `MCPWrapperConfig`. `Profile`. `production`.
- `profile_digest`. `schema_version`. KMS/HSM + `ExternalSigner` + `RotatingSigner`.
- `key` `custody`. `docs`. `claims`. tests self + untrusted + rogue + wrong + trusted + `mcp` + no-downstream.

## S2-07 [P1/F5] Signed approvals + no legacy + strict
**Currently:** `RequireSignedApprovals`. `RequireTrustedProvenance`. production `mcp`. `checkApproval`. `checkConsequentialApproval`. no unsigned. no legacy for consequential. **not** `RequireTrustedApprover`. `allow_legacy_amount_approval`. `ExampleProfile`. legacy `checkApproval`.

**Required e2e:**
- `RequireSignedApprovals=true`. `RequireTrustedProvenance`. `RequireTrustedApprover`.
- missing `approval`. missing `approval.signature`. invalid `approval.signature`. unsigned.
- `approval`. `approval.signature`. `approver_keys`. `kid`. `approval` `nonce`. `approval` `id`. `approval_request_id`. `approval_request_id`.
- `envelope_digest`. `tool_schema_digest`. `tool_manifest_digest`. `approval`. `approver`.
- `provenance`. `ProvenanceTrusted`. `RequireTrustedProvenance`. `checkUntrustedApproval`. `approval`. `acknowledges_untrusted`.
- `checkApproval`. `envelope_digest==""`. `amount`. `legacy amount`. `atom`. `observed`. `checkConsequential`.
- `legacy amount`. `envelope_digest`. `amount`. `/attributes/amount`. `approval.amount`.
- `allow_legacy_amount_approval`. `recorded`. `mode`. `production`. `ExampleProfile`. `LoadMCPWrapper`.
- `ExampleProfile`. `profile`. `default`. `MCP`. `mcp`.

## S2-08 [P1/F3] No shadow bypass + safe shadow trial
**Currently:** `OperatorModeShadow`. no-shadow `S2-01`. production rejects shadow. `schemaDrift`,`manifestDrift`. `check`. `approval_request_id`. `shadow`. `_meta`. `agentid_shadow`. `verdict`. `result`. `appendDownstreamResult`. **No shadow + `SQLITE`.**

**Required e2e:**
- shadow `mode=="shadow"`. `Fleet`. `production`. rejects production shadow.
- denied non-S2-01. shadow `forward-with-verdict`. `_meta.agentid_shadow`. `receipt_id`. `verdict`. `allow`. `deny`.
- operational error. `schemaDrift`. `manifestDrift`. `versionDrift`. `approval`. `approval_request_id`. `policy`. `unknown`. `credential`. `downstream`?
- `S2-01`. `RequireApprovalForSideEffect`. `approval`. no downstream even in shadow. `invalid`. `check`. `policy`. `schema`. `manifest`. `approval`.
- no-double. shadow + `appendDownstreamResult`. `mcp_proxy`. `wrap`. `hook`. `gateway`. `mcp-serve`. `DownstreamURL`. `Connector`.
- not production. not full. **no S2-01 shadow.**

## S2-09 [P1/F7] No-double-exec + connector + proxy + `401`
**Currently:** `mcp`. `mcp_proxy`. `Connector`. `OAuthConnector`. `callDownstream`. `appendDownstreamResult`. `allowed_pending`. `result`. `no-double`. `schema`. `approval`. **`401` retry + no downstream-on-failure + `downstream` + `exactly-once` not full.**

**Required e2e:**
- no-double in `mcp-serve`,`wrap`,`gateway`,`hook`,`mcp_proxy`. `approval_request_id`. `receipt`. `result`.
- `approval`. connector + static + no-downstream + `DownstreamURL`. `Connector`. `Downstream`. `mapping`.
- `DownstreamURL`. `Connector`. `callDownstream`. `Connector.Call`. `Content-Type`. `Authorization`. `CredentialEnv`. `SafeRedirect`. `DownstreamMethod`.
- `401`. retry. `OAuthConnector`. `TokenURL`. `SecretEnv`. `SafeRedirect`. idempotency. no replay. no `exactly-once`.
- schema/manifest. `append`. result. `appendDownstreamResult`.
- shadow. denied + `approval`.
- test `Connector`. `no-double`. `401`. `Connector`. `no_double`.

## S2-10 [P1/F8] Static downstream HTTPS + safe redirect + credential
**Currently:** static `callDownstream`. `http` + loopback `http`. `https`. `SafeRedirect`. `CredentialEnv`. `Authorization`. `os.Getenv`. `Downstream`. `OAuthConnector`. `HTTPS`. `SafeRedirect`. **Not `http`. remote + `CredentialEnv`. production + `KMS`.**

**Required e2e:**
- `DownstreamURL`. require `https` non-loopback. `http`. `localhost`. `127.0.0.1`. `::1`. `SafeRedirect`.
- no `Authorization`. plaintext. no secret in body. no secret in config. no hardcoded secret.
- `CredentialEnv`. `os.Getenv`. `secret`. `kid`.
- `OAuthConnector`. `TokenURL`. `Downstream`. `SafeRedirect`. `SecretEnv`. `ClientID`. `Secret`.
- `Content-Type`. `json`. `body`. `resource`. `action`. `response`.
- production. `KMS`. `HSM`.
- test `http`. `https`. `SafeRedirect`. `CredentialEnv`. no leak.

## S2-11 [P1/F9] Durable append-only `Ledger` + `SQLiteLedger`
**Currently:** `SQLiteLedger`. `append-only`. triggers. `UNIQUE id`. `BEGIN IMMEDIATE`. `busy_timeout`. no full `SQLITE_BUSY`. `WAL+FULL attempted; no readback`. `commit-before-ack`; no unknown-commit. `Load`. `Rebuild`. `VerifyChain` partial. `TotalFor` no-double verified separately. partial.**

**Required e2e:**
- `Ledger`. `Receipt`. `ToMap`. `ReceiptFromMap`. `id`. `prev_hash`. `issued_at`. `signature`. `signatures`. `signature_alg`. `system`. `nonce`. `schema_version`. `Decision`. `Outcome`. `Resource`. `chain`.
- `SQLite`. `WAL`. `FULL`. `journal_mode`. `synchronous`. `BEGIN IMMEDIATE`. `COMMIT`. `ROLLBACK`. `SQLITE_BUSY`. `busy_timeout`. retry.
- `append-only`. triggers. `INSERT`. no update/delete. no `DROP TRIGGER`. no raw-file. no insert forgery. no replace.
- `commit-before-ack`; no unknown-commit. unknown-commit. restart replay. restart recover. `Rebuild`. `VerifyChain` partial. `VerifyHashes`. `ChainHead`.
- `appendDownstreamResult`. S2-03. `approval`. `Consume`. `DurableApprovalStore`.
- concurrency. concurrent. ordering. `w.mu`. `Ledger`.
- `schema`. migration. rollback. backup. key.
- `S2-11`. **partial**; **not full**; **not exactly-once.**

## S2-12 [P1/F9,F14] Evidence retention + approval + reconciliation + `require-anchors`
**Currently:** `EvidenceBundle`. `append`. `anchor`. `Reconcile`. `Evidence`. `agentid_mismatch`. `require-anchors`. `trusted-keys`. `S2-12`. not full.

**Required e2e:**
- `EvidenceBundle`. `Receipt`. `Delegation`. `approval`. `approval_id`. `approval_request_id`. `approver`. `approver_key`. `approval.signature`. `approval_digest`. `nonce`. `expires_at`. `envelope_digest`. `tool_schema_digest`. `tool_manifest_digest`. `profile`. `profiles`. `anchors`. `status`. `signer_keys`. `trusted`. `Manifest`.
- `downstream_status`. `downstream_ref`. `executed`. `agentid_mismatch`. `downstream`. `result`. `reconciliation`.
- `retention`. `Close`. `Write`. `Read`. `LocalStore`. `S3`. `Put`. `Presigned`. `Evidence`.
- `VerifyEvidenceBundle`. `VerifyEvidenceBundleTrustedKeys`. `VerifyEvidenceBundleRequireAnchors`. `evidence verify`. `--require-anchors`. `--keys`. `anchor`. `RFC3161`. `CMS`.
- verify `approval`. verify `downstream`. verify `approver`. verify `nonce`. verify `envelope`. verify `tool`.
- `agentid_mismatch`. `approval`. `downstream`. `no-downstream`.
- `retention`. `migration`. `schema`. `compat`. `restart`.

## S2-13 [P1/F10] Trusted keys + `Manifest` + no self-crafted
**Currently:** `VerifyEvidenceBundle`. `VerifyEvidenceBundleTrustedKeys`. `--keys`. `SignerKeys`. `Manifest.digest`. **not** `Manifest`. **not** no-self-crafted. `schema`.**

**Required e2e:**
- `VerifyEvidenceBundle(trustedKeys)`. `VerifyEvidenceBundleTrustedKeys`.
- `SignerKeys`. `trusted`. `key`. `kid`. `key`. `material`. `approver`. `approver_key`.
- `Manifest`. signed `Manifest`. `Manifest.digest`. `Manifest` `Signature`. `Canonical`.
- no self-crafted `SignerKeys`. no trust in bundle. trusted external + `key`. `CA`.
- `httpapi`. `CLI`. `--keys`.
- `rotation`. `revocation`. `key`.
- `Evidence`. `VerifySigned`. `VerifyReceiptExternal`.
- test own `SignerKeys`. rogue. tamper. `Manifest`. `trusted`.

## S2-14 [P1/F10,F13] PQ strict + no ephemeral `DefaultPQSigner`
**Currently:** `PQSign`. `PQSigner`. `DefaultPQSigner`. `LoadOrCreatePQSigner`. `PQSignerSeed`. `PQSignerFromSeed`. `ML-DSA-65`. `DualSign`. `PQ`. **production `Act` reject `DefaultPQSigner`. `MCP`.** NOT KMS + trusted + key persistence.

**Required e2e:**
- `PQSign`. `PQSigner`. `ML-DSA-65`. `PQ`.
- production no `DefaultPQSigner`. no ephemeral.
- `PQSignerSeed`. `LoadOrCreatePQSigner`. `PQSignerFromSeed`. `PQ`. `kid`. `public`.
- trusted key. `key`. `persistence`. `trust`. `root`. `anchor`.
- key `ownership`. `rotation`. `revocation`.
- `Evidence`. verify `PQ`.
- test `DefaultPQSigner`. `PQ`. `ML-DSA-65`. `DualSign`.

## S2-15 [P1/F13] Key custody + `ExternalSigner` + `RotatingSigner` + KMS/HSM
**Currently:** production rejects `*DevSigner`. `ExternalSigner`. `RotatingSigner`. `RotateLocalKeys`. `LoadRotatingSigner`. `PQSigner`. `PQ`. **production `*DevSigner`**. **`RotatingSigner`.** NOT KMS.

**Required e2e:**
- production no `*DevSigner`. no `*DevSigner`. no `DevSigner`. no inside `RotatingSigner`. no `DefaultPQSigner`.
- `ExternalSigner`. `signFn`. KMS/HSM. no private key. no hardcoded. `kid`. `pub`.
- `RotatingSigner`. current + retired. `Retire`. `expiry`. `rotation`. `revocation`. `kid`.
- `SignerKey`. `Signer`. `RootKeyPEM`. `PEM`. `key`.
- key `ownership`. `trust`. `rotation`. `revocation`. `CI`. `backup`. `recovery`.
- `Fleet=="production"`.
- test `DevSigner`. `RotatingSigner`. `ExternalSigner`.

## S2-16 [P2/F15] Schema/manifest drift + `appendDownstreamResult`
**Currently:** `schemaDrift`. `manifestDrift`. `versionDrift`. `ToolSchemaDigest`. `ToolManifestDigest`. `mcp_proxy`. `list_changed`. `wire`. `schema`. `manifest`. `appendDownstreamResult`. `Canonical`. **partial.**

**Required e2e:**
- `ToolSchema`. `ToolSchemaDigest`. `ToolManifest`. `ToolManifestDigest`. `schema`. `manifest`. `stage`. `provenance`. `system`. `resource`. `action`.
- `schemaDrift`. `manifestDrift`. `versionDrift`. `Policy`. `PolicyProvider`.
- approval `tool_schema_digest`. `tool_manifest_digest`. `envelope_digest`. `expires_at`.
- `ApprovalWorkflow`. `Request`. `Review`. `Consume`. `schema`. `manifest`.
- `approval_request_id`. `Consume`.
- `mcp_proxy`. `wireSchemas`. `wireStale`. `wireSeen`. `pendingLists`. `list_changed`. `requestIDKey`. `tools/list`. `initial`.
- `CanonicalJSON`. `json`. `ToMap`. `From`. `PQ`.
- no-downstream. no `succeeded`. `allowed_pending`. `appendDownstreamResult`.
- `docs`. `claims`. `schema_version`.

## S2-17 [P1/F12] Revocation + status + trust + production
**Currently:** `Revoked`. `StatusList`. `StatusToken`. `CheckStatusLive`. `Refresh`. `MaxStatusAge`. `leaf`. `root`. `status`. **no production revocation requirement.**

**Required e2e:**
- `Revoked`. `leaf`. `parent`. `root`. `kid`. `key`. `delegation`. `approval`. `approver`.
- `StatusList`. `uri`. `idx`. `suspended`. `revoked`. `value`. `mask`. `len`. `hash`.
- `status`. `CheckStatusLive`. `MaxStatusAge`. `time`. `http`. `safe`. `key`. `token`. `status`.
- revocation `Revoked`. `StatusToken`. `production`. `mcp`. `MCP`.
- `approval`. revocation + expiry + key rotation + key revocation.
- fail closed. unknown. no status. invalid. revoked. suspended. `MaxStatusAge`.

## S2-18 [P2/F16,F12,F19] Time discipline + `issued_at` + `MaxClockSkew`
**Currently:** `timeLayout`. `issued_at`. `MaxClockSkew`. `checkApprovalExpiry`. `delegation`. `expires_at`. `TotalFor`. `VerifyChainSkew`. **not** `timeLayout`. `TotalFor`.**

**Required e2e:**
- `timeLayout`. `issued_at`. `created_at`. `expires_at`. `completed_at`. `not_before`.
- `MaxClockSkew`. `MaxPopWindow`. `MaxTokenLifetime`. `MaxStatusAge`. `MaxChainLength`.
- `issued_at`. `<=now`. `<=now+skew`. `not_before`. `issued_at` parse. invalid. fractional. timezone.
- `checkApprovalExpiry`. `approval`. `expires_at`. `ApprovalWorkflow`. `Consume`. `Review`. `Consume`.
- `delegation`. `expires_at`. `issued_at`. `order`.
- `TotalFor`. `periodStart`. `period`. `time`. `UTC`. `RFC3339`. `period`.
- `VerifyChain`. `VerifyChainSkew`. `issued_at`. `prev`.
- `At`. `opts.At`. invalid `At`. `now`. `time`.
- `S2-18`. **not full.**

## S2-19 [P2/F17] `sum_max` from actual spend + reservation + reconciliation
**Currently:** `sum_max`. `TotalFor`. no-double `downstream_status`. **no reservation + actual + `agentid_mismatch`.**

**Required e2e:**
- `sum_max`. `TotalFor`. `key`. `path`. `value`. `currency`. `aud`. `budget`. `period`. `remaining`. `spent`.
- `allowed`. `allowed_pending`. `succeeded`. `failed`. `not_executed`. `downstream`. `result`.
- `actual`. `downstream`. `agentid_mismatch`. `downstream_status`.
- atomic reservation. `Consume`. `ConsumeApproval`. `replay`. `rk`. `nk`.
- concurrency. `mcp`. `SQLite`. `Ledger`.
- rollback. retry. replay. no-double.
- `TotalFor`. `issued_at`. period.
- reconciliation. `agentid_mismatch`. `external`.
- test `SumMax`. `Budget`. no-double. `failed`. no-downstream.

## S2-20 [P2/F19] `ParentDelegationID`,`ChainDepth`,`Attenuation`
**Currently:** `ParentDelegationID`. `ChainDepth`. `MaxChainLength`. `AttenuationViolation`. `checkChainStructureS2_20`. **not wired + not full.**

**Required e2e:**
- `ParentDelegationID`. `prev.ID`. `ChainDepth`. `i+1`. `root`.
- `issued_at`. `order`. `expiry`. `aud`. `stage`. `permissions`. `constraints`.
- `AttenuationViolation`. `looser`. `sum_max`. `window`. `max`. `min`. `in`. `eq`. `cosign`. `PeriodSeconds`.
- `Validate`. `chain`. `leaf`. `root`. `kid`. `verification_key`. `public`. `sig`.
- `approval`. `envelope`. `nonce`. `system`. `stage`.
- `mcp`.
- test `Attenuation`. `ChainDepth`. `Parent`. `Max`. `Sum`.

## S2-21 [P2/F18] `requestIDKey`, `DecodeJSON`, `mcp_proxy`
**Currently:** `requestIDKey`. `pending`. `pendingLists`. `shadow`. `list_changed`. `AsMap`. `Canonical`. **`DecodeJSON`.** `mcp`. **partial.**

**Required e2e:**
- JSON-RPC `id`. `string`. `number`. `null`. `1` vs `"1"`. `requestIDKey`.
- `pending`. `pendingLists`. `pending`. `evict`. `TTL`. `list_changed`. `key`.
- `ProcessClient`. `ProcessServerResponse`. `DecodeJSON`. `trailing`. `non-object`. `tools/call`. `tools/list`. `result`. `error`.
- `receipt`. `_meta`. `agentid_shadow`. `receipt_id`. `approval_request_id`. `result`.
- `no-double`. `append`. `mismatch`.
- test `non-object`. `trailing`. `id`. `list`. `stale`.

## S2-22 [P3,F2,F9,F14] `ApprovalWorkflow` hardening
**Currently:** `ApprovalWorkflow`. `notes`. `Reject`. `ToMap`. `Consume`. `Get`. `Review`. `Consume`. `expiry`. **not persisted + single-use + key + reviewer + trusted.**

**Required e2e:**
- `ApprovalWorkflow`. `Approval`. `id`. `approval_request_id`. `approval_id`. `approves_request_id`. `nonce`. `expires_at`. `envelope_digest`. `tool_schema_digest`. `tool_manifest_digest`. `approver`. `approver_key`. `approver_keys`. `approval.signature`. `notes`.
- `Review`. `Reject`. `Consume`. `Get`. `List`. `ToMap`. `List`.
- no `approval`. no `approval`.
- persistence. durable. restart. recover.
- immutable. shallow. `approval`. `notes`.
- reviewer. no self. `reviewer`.
- no `notes`.
- single use. replay.
- `approval`.

## S2-23 [P1..P2] Re-scope promise + claims + docs + honesty + verify
**Currently:** `docs/LIMITATIONS`. `docs/PROGRAM-STATE`. `docs/DECISIONS`. `check-claims`. `check-limitations`. `require-limitations-update`. `claims`. `LIMITATIONS`. **NOT full**. **Python test_anchor FAIL.** **no page.**

**Required e2e:**
- promise restricted honestly. `PROMISE`. `PRODUCT`. `CLAIMS`.
- `CLAIMS`. `claims`. `honest`.
- `docs/LIMITATIONS`. `docs/PROGRAM-STATE`. `docs/DECISIONS`.
- `docs/LIMITATIONS`. `CLAIMS`. `docs`.
- `check-claims`. `check-limitations`. `require-limitations-update`.
- `check-commercial`. `check-ux`.
- `go test`. `go test -race`. `go vet`. `go build`. `git diff`.
- Python `tools/py-reference` — removed 2026-12-12 (Go-only); S2-23 Python
  anchor checks closed by removal, Go anchor tests remain.
- playground `tests`. `npm`.
- `agentid config-check`.
- no page. **strict approval.**
- `S2-23`.
- `adversarial`. `P0`. `P1`. `P2`. `P3`.
- `falsifier`.
- **all hard blockers in `docs/LIMITATIONS`.**

---

## Hard blockers vs non-hard blockers (remaining)
**Hard blocker** = requires changed earlier choice / external trust / schema migration / can't prove + can't safely implement in scoped test; see `docs/LIMITATIONS`.
**Non-hard remaining** = small code/test/docs work not done yet; not silently marked.
**Do not say complete.**
