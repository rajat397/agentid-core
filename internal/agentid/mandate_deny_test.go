package agentid

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
)

func TestDenyListParsesLegacyStringsAndV1Clauses(t *testing.T) {
	var got struct {
		Deny DenyList `json:"deny"`
	}
	if err := json.Unmarshal([]byte(`{"deny":["delete_production_data",{"action":"get","system":"prod-db"}]}`), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Deny) != 2 || got.Deny[0].Action != "delete_production_data" || got.Deny[1].System != "prod-db" {
		t.Fatalf("deny = %+v", got.Deny)
	}
	// Action-only clauses round-trip as bare strings, so legacy mandate digests
	// (and already-signed mandates) stay stable.
	raw, err := json.Marshal(got.Deny)
	if err != nil {
		t.Fatal(err)
	}
	want := `["delete_production_data",{"action":"get","system":"prod-db"}]`
	if string(raw) != want {
		t.Fatalf("round trip = %s, want %s", raw, want)
	}
}

func TestDenyClauseNarrowsBySystem(t *testing.T) {
	m := &Mandate{
		AgentID:   "a",
		Principal: map[string]any{"id": "op"},
		ExpiresAt: "2030-01-01T00:00:00Z",
		Allow: MandateAllow{Permissions: []Grant{
			{Effect: "read", Action: "get", System: "prod-db"},
			{Effect: "read", Action: "get", System: "staging-db"},
		}},
		Deny: DenyList{{Action: "get", System: "prod-db"}},
	}
	tools := []ToolMapping{
		{Name: "p", Action: "get", System: "prod-db"},
		{Name: "s", Action: "get", System: "staging-db"},
	}
	_, constraints, err := mandateConstraints(m, tools)
	if err != nil {
		t.Fatal(err)
	}
	perms, ok := constraints["permissions"].([]any)
	if !ok {
		t.Fatalf("constraints[permissions] = %T, want []any", constraints["permissions"])
	}
	var got []string
	for _, p := range perms {
		pm := p.(map[string]any)
		got = append(got, pm["action"].(string)+"|"+pm["system"].(string))
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"get|staging-db"}) {
		t.Fatalf("permissions = %v, want [get|staging-db] (the prod-db deny must not leak to staging)", got)
	}
}

func TestValidateMandateRejectsUnenforceableDenyClause(t *testing.T) {
	base := func(c Clause) *Mandate {
		return &Mandate{
			AgentID:   "a",
			Principal: map[string]any{"id": "op"},
			ExpiresAt: "2030-01-01T00:00:00Z",
			Allow:     MandateAllow{Permissions: []Grant{{Effect: "read", Action: "get", System: "db"}}},
			Deny:      DenyList{c},
		}
	}
	for name, clause := range map[string]Clause{
		"no selector": {},
		"predicate":   {Action: "get", Predicate: map[string]any{"type": "eq"}},
	} {
		if err := validateMandate(base(clause)); err == nil {
			t.Errorf("%s: validateMandate accepted, want error", name)
		}
	}
	if err := validateMandate(base(Clause{Action: "get", System: "db"})); err != nil {
		t.Errorf("valid deny clause rejected: %v", err)
	}
}
