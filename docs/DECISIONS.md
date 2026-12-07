# Decisions


## D-S2-05-schema-v2 (accepted, user-approved, no reopening unless evidence changes)
**Decision.** Since no users and full correctness/production-grade are required, replace incremental v1 patches with **versioned `schema_version=2`**, not keep accumulating additive fields on v1. Ship **full S2-05**, not smallest slice. 

**Required scope.** 
- `Receipt` + `Receipt.Body` v2 `approval`; `approval_id`; `approval_request_id`; `approver`; `approver_key`; `nonce`; `expires_at`; `envelope_digest`; `tool_schema_digest`; `tool_manifest_digest`; `approval.signature`; `approver_keys`; `approval.approver != actor`; `notes` recorded but **not authority**; `approval_id` resolvable. 
- `approval` object + `approval_id`,`approval_request_id`,`approver`,`approver_key`,`nonce`,`expires_at`,`envelope_digest`,`tool_schema_digest`,`tool_manifest_digest`,`approval.signature`. 
- `approval` `id` vs `approval_id`, `approves_request_id`, `approval_request_id` mapping. 
- S2-04 v2 retained `id`,`issued_at`,`signature_alg`,`system`,`nonce`,`envelope_digest`,`approval`, `downstream_status`, etc as full F11/S2-05 requires; `id=rcp_+Hash(Body-without-id)`. 
- `DurableApprovalWorkflow`; `ApprovalWorkflow` durable pending/approved/rejected/used; `approval_request_id`; `approval_id`; key registry. 
- ordering + replay + atomic consume. 
- `EvidenceBundle` v2. 
- `MaxClockSkew`,`issued_at`,`timeLayout`,`TotalFor`,S2-18. 
- S2-03 `downstream_status`,`downstream_ref`,`executed`,`agentid_mismatch`, downstream reconciliation; **NOT exactly-once unless proven.** 
- KMS/HSM + trusted key ownership + rotation + revocation. 
- `PQ`,`multi-sig`. 
- testdata + `tests/fixtures` + `demo-anchor*` + `testdata/vectors` regen; verify v1 reads separately; no append-only silent rewrite. 
- docs + claims + LIMITATIONS + PROGRAM-STATE; adversarial; checks. 

**Correctness.** no overclaim; evidence required; no skipped; no push unless explicitly. 
**Rejected.** continue piecemeal on v1; smallest slice; `id` inside `Body` circular; `approver_keys` = trusted key registry; `approval_request_id` consumed before validation without rollback. 
**Rollback.** verify v1 reads; migration; no append-only history rewrite; backup; schema version explicit. 
**Resume pointer.** implement `schema_version=2` full S2-05; update `docs/PROGRAM-STATE`, `docs/LIMITATIONS`, kodand; run checks; adversarial. 
