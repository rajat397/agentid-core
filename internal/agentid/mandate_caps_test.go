package agentid

import (
	"encoding/json"
	"testing"
)

func TestCapsListParsesAndLegacyRoundTrips(t *testing.T) {
	var got struct {
		Caps MandateCaps `json:"caps"`
	}
	if err := json.Unmarshal([]byte(`{"caps":[{"key":"ads","amount":50000,"unit":"USD"}]}`), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Caps.List) != 1 || got.Caps.List[0].Key != "ads" || got.Caps.List[0].Amount != 50000 {
		t.Fatalf("caps = %+v", got.Caps)
	}
	var legacy struct {
		Caps MandateCaps `json:"caps"`
	}
	if err := json.Unmarshal([]byte(`{"caps":{"max_amount":{"value":"10.00","currency":"USD"}}}`), &legacy); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"caps":{"max_amount":{"value":"10.00","currency":"USD"}}}` {
		t.Fatalf("legacy caps round trip = %s", raw)
	}
}

func TestCapsListCompilesToBudgetPredicate(t *testing.T) {
	m := &Mandate{
		AgentID:   "a",
		Principal: map[string]any{"id": "op"},
		ExpiresAt: "2030-01-01T00:00:00Z",
		Allow: MandateAllow{
			Permissions: []Grant{
				{Effect: "spend", Action: "buy", System: "ads"},
				{Effect: "spend", Action: "scale", System: "cloud"},
			},
			Caps: MandateCaps{List: []Cap{{Key: "ads-budget", Amount: 50000, Unit: "USD"}}},
		},
	}
	tools := []ToolMapping{
		{Name: "b", Action: "buy", System: "ads", BudgetKey: "ads-budget", AllowedArgs: []string{"amount"}},
		{Name: "s", Action: "scale", System: "cloud", BudgetKey: "cloud-budget", AllowedArgs: []string{"amount"}},
	}
	_, constraints, err := mandateConstraints(m, tools)
	if err != nil {
		t.Fatal(err)
	}
	preds, _ := constraints["predicates"].([]any)
	if len(preds) != 1 {
		t.Fatalf("predicates = %v, want one sum_max", constraints["predicates"])
	}
	p := preds[0].(map[string]any)
	if p["type"] != "sum_max" || p["max"] != "500.00" || p["key"] != "ads-budget" {
		t.Fatalf("predicate = %v, want sum_max 500.00 key ads-budget", p)
	}
	actions, _ := p["actions"].([]any)
	if len(actions) != 1 || actions[0] != "buy" {
		t.Fatalf("actions = %v, want [buy]: the ads cap must not cover cloud", actions)
	}
}

func TestCapsListValidation(t *testing.T) {
	base := func(caps MandateCaps) *Mandate {
		return &Mandate{
			AgentID:   "a",
			Principal: map[string]any{"id": "op"},
			ExpiresAt: "2030-01-01T00:00:00Z",
			Allow:     MandateAllow{Permissions: []Grant{{Effect: "spend", Action: "buy", System: "ads"}}, Caps: caps},
		}
	}
	for name, caps := range map[string]MandateCaps{
		"duplicate key": {List: []Cap{{Key: "k", Amount: 1, Unit: "USD"}, {Key: "k", Amount: 2, Unit: "USD"}}},
		"negative":      {List: []Cap{{Key: "k", Amount: -1, Unit: "USD"}}},
		"empty unit":    {List: []Cap{{Key: "k", Amount: 1}}},
		"mixed shapes":  {List: []Cap{{Key: "k", Amount: 1, Unit: "USD"}}, MonthlySpendUSD: "10.00"},
	} {
		if err := validateMandate(base(caps)); err == nil {
			t.Errorf("%s: validateMandate accepted, want error", name)
		}
	}
	unknownUnit := base(MandateCaps{List: []Cap{{Key: "k", Amount: 1, Unit: "XYZ"}}})
	if _, _, err := mandateConstraints(unknownUnit, []ToolMapping{{Name: "t", Action: "buy", System: "ads", BudgetKey: "k", AllowedArgs: []string{"amount"}}}); err == nil {
		t.Error("unknown cap unit accepted, want error")
	}
}
