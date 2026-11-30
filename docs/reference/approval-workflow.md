# Approval workflow — reviewable obligations

E32 supplies the human surface for obligations the validator already enforces.

## Flow

1. The PEP validates an action. If the result is `indeterminate` with
   `cosign_above` or `cosign_untrusted`, it creates an `ApprovalRequest`
   bound to the action envelope digest and tool manifest/schema digests and returns JSON-RPC `-32000` with
   `error.data.approval_request_id`. No approval means no downstream call.
2. A reviewer lists pending requests and approves or rejects. Approval produces
   a signed artifact via `SignApproval`, including
   `approves_request_id`, `tool_schema_digest`, `tool_manifest_digest`, and the `acknowledges_untrusted` flag where relevant.
3. The agent retries with the opaque `approval_request_id`. The PEP checks the
   request is approved **and** that its envelope digest still matches the
   retried action, then supplies the artifact to the validator. If the tool
   manifest/schema digest changed after approval, the PEP denies before downstream
   credential use and still emits a signed receipt.

`approval_request_id` is excluded from the action envelope so the digest stays
stable across retries. Rejected or mismatched requests never reach the
validator as approvals.

## Integration scenario (test-first)

`integration/approval_workflow_test.go` went RED (no workflow) → GREEN: an
over-threshold denial produced a request, approval allowed the retry, rejection
left the action blocked. `internal/agentid/w5_schema_drift_test.go` verifies schema drift after approval is denied before downstream credential use, emits one signed receipt, and passes offline chain verification.

## Falsifier

A denial without a request id, a rejected request authorizing a call, an
approval for a different action digest being accepted, or tool schema/manifest
drift after approval reaching downstream — scenario and unit tests attack all.
