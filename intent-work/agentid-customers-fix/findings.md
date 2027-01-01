# Findings — /customers fix batch

- KNOWN: HEAD dd43057 (dirty tree, tag describe v0.5.1-6-gdd43057-dirty); `/tmp/opencode/agentid-current` built `go build -o /tmp/opencode/agentid-current ./cmd/agentid` → `agentid dev (go)`.
- KNOWN: old demo mandate fails current compile with exit 1 verbatim above (R1).
- KNOWN: v1 fixture shape in `internal/agentid/mandate_v1_test.go` `validV1Mandate()` + `compile_yaml_test.go` `v1MiniatureYAML`: schema_version/id/version/principal{kind,issuer,subject}/agent_id/environment/purpose/allow.permissions[{effect,action,system}]/deny[]/require_approval[]/stage_ceiling/data_classes/session_scope/approver_registry/expires_at/recertify_every/evidence_retention/provenance/trust_source.
- KNOWN: tools.json 8-entry shape from scenario doc §6 is the current registry input (compile reads it; config check verifies).
- LIMITING FACTOR: mandate format migration (R2). Mitigation: hand-write v1 mandate in /tmp demo env only; keep call sequence unchanged.
- DEFERRED: docs/market/** untouched per founder touch list; deviation recorded in DESIGN.md + LIMITATIONS.
