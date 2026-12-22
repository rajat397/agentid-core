package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// draftGrantEffect maps a tool stage to the closest mandate effect. A draft is
// reviewed by an operator before enforcement, so the mapping only has to be
// conservative, not exact.
func draftGrantEffect(stage string) string {
	if stage == StageRead {
		return "read"
	}
	return "write"
}

// legacyDraftAsV1 writes a v1 copy of a generated legacy draft mandate.
// The import/discovery draft generators still emit the legacy three-artifact
// shape (P1-R14 import is not implemented); compile now accepts only v1, so
// this models the operator step of completing a draft before compiling it.
// It converts allow.systems to exact allow.permissions grants (from the draft's
// tools) and legacy approval fields to their v1 spellings.
func legacyDraftAsV1(t *testing.T, draftPath, toolsPath string) string {
	t.Helper()
	data, err := os.ReadFile(draftPath)
	if err != nil {
		t.Fatal(err)
	}
	var draft map[string]any
	if err := json.Unmarshal(data, &draft); err != nil {
		t.Fatal(err)
	}

	var tools []ToolMapping
	toolsData, err := os.ReadFile(toolsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(toolsData, &tools); err != nil {
		t.Fatal(err)
	}
	var permissions []any
	for _, tool := range tools {
		permissions = append(permissions, map[string]any{
			"effect": draftGrantEffect(tool.Stage), "action": tool.Action, "system": tool.System,
		})
	}
	if len(permissions) == 0 {
		for _, raw := range AsSlice(AsMap(draft["allow"])["systems"]) {
			system := stringValue(raw)
			permissions = append(permissions, map[string]any{"effect": "write", "action": system + ".call", "system": system})
		}
	}
	allow := map[string]any{"permissions": permissions}
	if caps, ok := AsMap(draft["allow"])["caps"]; ok {
		// The v1 validator still accepts the legacy caps object (P1-E).
		allow["caps"] = caps
	}
	// The draft's principal carries no issuer on purpose (a generated draft
	// never proposes a trust anchor, P1-R10); completing it is the operator
	// step this helper models.
	principal := AsMap(draft["principal"])
	if principal == nil {
		principal = map[string]any{}
	}
	if stringField(principal, "kind") == "" {
		principal["kind"] = "human"
	}
	if stringField(principal, "issuer") == "" {
		principal["issuer"] = "https://accounts.example.com"
	}
	if stringField(principal, "subject") == "" {
		principal["subject"] = "operator"
	}
	overrides := map[string]any{
		"agent_id":   stringField(draft, "agent_id"),
		"principal":  principal,
		"expires_at": stringField(draft, "expires_at"),
		"allow":      allow,
	}
	if approvals := AsSlice(draft["require_approval"]); len(approvals) > 0 {
		var converted []any
		for _, raw := range approvals {
			rule := AsMap(raw)
			role := stringField(rule, "approver_role")
			if role == "" {
				role = stringField(rule, "approver")
			}
			if role == "" {
				role = "REPLACE-ME" // the draft warned: no approver recorded
			}
			entry := map[string]any{"approver_role": role}
			if system := stringField(rule, "system"); system != "" {
				entry["system"] = system
			}
			if effect := stringField(rule, "effect"); effect != "" {
				entry["effect"] = effect
			}
			if amount := AsMap(rule["amount_above"]); amount != nil {
				entry["amount_above"] = amount
			} else if above := stringField(rule, "above_usd"); above != "" {
				entry["amount_above"] = map[string]any{"value": above, "currency": "USD"}
			}
			converted = append(converted, entry)
		}
		overrides["require_approval"] = converted
	}
	v1 := v1Mandate(overrides)
	outData, err := json.Marshal(v1)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "mandate.v1.json")
	if err := os.WriteFile(out, outData, 0o644); err != nil {
		t.Fatal(err)
	}
	return out
}
