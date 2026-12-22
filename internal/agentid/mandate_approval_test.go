package agentid

import "testing"

func TestApprovalRuleAmountAboveAndSystemScope(t *testing.T) {
	m := &Mandate{
		AgentID:   "a",
		Principal: map[string]any{"id": "op"},
		ExpiresAt: "2030-01-01T00:00:00Z",
		Allow: MandateAllow{Permissions: []Grant{
			{Effect: "write", Action: "refund", System: "zendesk"},
			{Effect: "write", Action: "credit", System: "stripe"},
		}},
		RequireApproval: []MandateApproval{
			{System: "zendesk", AmountAbove: &MandateAmount{Value: "500.00", Currency: "USD"}, ApproverRole: "finance-lead", Dual: true},
		},
	}
	tools := []ToolMapping{
		{Name: "r", Action: "refund", System: "zendesk", AllowedArgs: []string{"amount"}},
		{Name: "c", Action: "credit", System: "stripe", AllowedArgs: []string{"amount"}},
	}
	_, constraints, err := mandateConstraints(m, tools)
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
		return &Mandate{
			AgentID:         "a",
			Principal:       map[string]any{"id": "op"},
			ExpiresAt:       "2030-01-01T00:00:00Z",
			Allow:           MandateAllow{Permissions: []Grant{{Effect: "write", Action: "refund", System: "zendesk"}}},
			RequireApproval: []MandateApproval{a},
		}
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
