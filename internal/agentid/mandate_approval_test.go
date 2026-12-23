package agentid

import "testing"

func TestApprovalRuleAmountAboveAndSystemScope(t *testing.T) {
	m := v1MandateStruct(t, map[string]any{
		"agent_id": "a",
		"allow": map[string]any{"permissions": []any{
			map[string]any{"effect": "write", "action": "refund", "system": "zendesk"},
			map[string]any{"effect": "write", "action": "credit", "system": "stripe"},
		}},
		"require_approval": []any{
			map[string]any{"system": "zendesk", "amount_above": map[string]any{"value": "500.00", "currency": "USD"}, "approver_role": "finance-lead", "dual": true},
		},
	})
	tools := []ToolMapping{
		{Name: "r", Action: "refund", System: "zendesk", AllowedArgs: []string{"amount"}},
		{Name: "c", Action: "credit", System: "stripe", AllowedArgs: []string{"amount"}},
	}
	_, constraints, _, _, err := mandateConstraints(m, tools)
	if err != nil {
		t.Fatal(err)
	}
	preds, ok := constraints["predicates"].([]any)
	if !ok || len(preds) != 1 {
		t.Fatalf("predicates = %v, want exactly one cosign_above", constraints["predicates"])
	}
	p := preds[0].(map[string]any)
	if p["type"] != "cosign_above" || p["value"] != "500.00" {
		t.Fatalf("predicate = %v, want cosign_above 500.00", p)
	}
	actions, _ := p["actions"].([]any)
	if len(actions) != 1 || actions[0] != "refund" {
		t.Fatalf("actions = %v, want [refund]: a zendesk approval rule must not widen to stripe", actions)
	}
}

func TestApprovalRuleValidation(t *testing.T) {
	base := func(a MandateApproval) *Mandate {
		return v1MandateStruct(t, map[string]any{
			"agent_id": "a",
			"allow": map[string]any{"permissions": []any{
				map[string]any{"effect": "write", "action": "refund", "system": "zendesk"},
			}},
			"require_approval": []any{a},
		})
	}
	for name, rule := range map[string]MandateApproval{
		"no selector":                {ApproverRole: "finance"},
		"no approver identity":       {System: "zendesk"},
		"amount_above without value": {AmountAbove: &MandateAmount{}, ApproverRole: "finance"},
	} {
		if err := validateMandate(base(rule)); err == nil {
			t.Errorf("%s: validateMandate accepted, want error", name)
		}
	}
	if err := validateMandate(base(MandateApproval{System: "zendesk", ApproverRole: "finance"})); err != nil {
		t.Errorf("valid approval rule rejected: %v", err)
	}
}
