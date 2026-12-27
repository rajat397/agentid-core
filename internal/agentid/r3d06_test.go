package agentid

import (
	"strings"
	"testing"
)

// R3 slice (c) / D-06: a non-amount require_approval rule with an
// effect+system selector compiles to a projected approval predicate
// and is enforced at Validate; unprojectable rules still refuse.
func TestNonAmountApprovalRuleProjectedAndEnforced(t *testing.T) {
	m := v1MandateStruct(t, map[string]any{
		"agent_id": "a",
		"allow": map[string]any{"permissions": []any{
			map[string]any{"effect": "delete", "action": "vault.purge", "system": "vault"},
			map[string]any{"effect": "read", "action": "vault.read", "system": "vault"},
			map[string]any{"effect": "delete", "action": "archive.purge", "system": "archive"},
		}},
		"require_approval": []any{
			map[string]any{"effect": "delete", "system": "vault", "approver_role": "sec-lead"},
		},
	})
	tools := []ToolMapping{
		{Name: "purge", Action: "vault.purge", System: "vault", Effect: "delete", Stage: StageSideEffect},
		{Name: "read", Action: "vault.read", System: "vault", Effect: "read", Stage: StageRead},
		{Name: "apurge", Action: "archive.purge", System: "archive", Effect: "delete", Stage: StageSideEffect},
	}
	_, constraints, _, _, err := mandateConstraints(m, tools)
	if err != nil {
		t.Fatalf("projectable non-amount rule refused: %v", err)
	}
	preds := AsSlice(constraints["predicates"])
	found := false
	for _, raw := range preds {
		pred := AsMap(raw)
		if stringField(pred, "type") == "require_approval" {
			found = true
			actions := strings.Join(func() []string {
				out := []string{}
				for _, a := range AsSlice(pred["actions"]) {
					out = append(out, stringValue(a))
				}
				return out
			}(), ",")
			if !strings.Contains(actions, "vault.purge") || strings.Contains(actions, "archive.purge") {
				t.Fatalf("projected actions = %q, want vault.purge only", actions)
			}
		}
	}
	if !found {
		t.Fatalf("no require_approval predicate projected: %v", preds)
	}

	signer, rootPub := newSigner(t, "d06_issuer")
	chainDelegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	chain := []Delegation{chainDelegation}
	// Isolate the projected rule: the profile's blanket side-effect
	// approval is disabled here so only the require_approval predicate
	// can block the vault delete.
	profile := ExampleProfile()
	profile.RequireApprovalForSideEffect = false
	deleteVault := map[string]any{"action": "vault.purge", "system": "vault", "stage": StageSideEffect}
	if result := Validate(chain, deleteVault, profile, rootPub, ValidationOptions{}); result.Outcome == "valid" {
		t.Fatalf("delete on vault without approval must not validate: %+v", result)
	}
	readVault := map[string]any{"action": "vault.read", "system": "vault", "stage": StageRead}
	if result := Validate(chain, readVault, profile, rootPub, ValidationOptions{}); result.Outcome != "valid" {
		t.Fatalf("read on vault must validate without approval: %+v", result)
	}
	deleteArchive := map[string]any{"action": "archive.purge", "system": "archive", "stage": StageSideEffect}
	if result := Validate(chain, deleteArchive, profile, rootPub, ValidationOptions{}); result.Outcome != "valid" {
		t.Fatalf("delete on archive (no rule) must validate: %+v", result)
	}
}
