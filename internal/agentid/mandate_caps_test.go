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
	m := v1MandateStruct(t, map[string]any{
		"agent_id": "a",
		"allow": map[string]any{
			"permissions": []any{
				map[string]any{"effect": "spend", "action": "buy", "system": "ads"},
				map[string]any{"effect": "spend", "action": "scale", "system": "cloud"},
			},
			"caps": []any{map[string]any{"key": "a/ads-budget", "amount": 50000, "unit": "USD"}},
		},
	})
	tools := []ToolMapping{
		{Name: "b", Action: "buy", System: "ads", BudgetKey: "a/ads-budget", AllowedArgs: []string{"amount"}},
		{Name: "s", Action: "scale", System: "cloud", BudgetKey: "a/cloud-budget", AllowedArgs: []string{"amount"}},
	}
	_, constraints, _, _, err := mandateConstraints(m, tools)
	if err != nil {
		t.Fatal(err)
	}
	preds, _ := constraints["predicates"].([]any)
	if len(preds) != 1 {
		t.Fatalf("predicates = %v, want one sum_max", constraints["predicates"])
	}
	p := preds[0].(map[string]any)
	if p["type"] != "sum_max" || p["max"] != "500.00" || p["key"] != "a/ads-budget" {
		t.Fatalf("predicate = %v, want sum_max 500.00 key a/ads-budget", p)
	}
	actions, _ := p["actions"].([]any)
	if len(actions) != 1 || actions[0] != "buy" {
		t.Fatalf("actions = %v, want [buy]: the ads cap must not cover cloud", actions)
	}
}

func TestCapsListValidation(t *testing.T) {
	base := func(caps any) *Mandate {
		return v1MandateStruct(t, map[string]any{
			"agent_id": "a",
			"allow": map[string]any{
				"permissions": []any{map[string]any{"effect": "spend", "action": "buy", "system": "ads"}},
				"caps":        caps,
			},
		})
	}
	for name, caps := range map[string]any{
		"duplicate key": []any{
			map[string]any{"key": "k", "amount": 1, "unit": "USD"},
			map[string]any{"key": "k", "amount": 2, "unit": "USD"},
		},
		"negative":   []any{map[string]any{"key": "k", "amount": -1, "unit": "USD"}},
		"empty unit": []any{map[string]any{"key": "k", "amount": 1}},
	} {
		if err := validateMandate(base(caps)); err == nil {
			t.Errorf("%s: validateMandate accepted, want error", name)
		}
	}
	// The mixed object/list shape cannot be expressed in JSON, so it is set
	// in memory on a parsed v1 mandate.
	mixed := base([]any{map[string]any{"key": "k", "amount": 1, "unit": "USD"}})
	mixed.Allow.Caps.MonthlySpendUSD = "10.00"
	if err := validateMandate(mixed); err == nil {
		t.Error("mixed shapes: validateMandate accepted, want error")
	}
	unknownUnit := base([]any{map[string]any{"key": "k", "amount": 1, "unit": "XYZ"}})
	if _, _, _, _, err := mandateConstraints(unknownUnit, []ToolMapping{{Name: "t", Action: "buy", System: "ads", BudgetKey: "k", AllowedArgs: []string{"amount"}}}); err == nil {
		t.Error("unknown cap unit accepted, want error")
	}
}
