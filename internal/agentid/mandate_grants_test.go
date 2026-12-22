package agentid

import (
	"reflect"
	"sort"
	"testing"
)

// A tool whose action and system each appear somewhere in the mandate must not
// get a permission unless the exact pair is granted (P1-R03): grants are exact
// triples, never a Cartesian product of their dimensions.
func TestMandateExactGrantTuplesNeverWiden(t *testing.T) {
	m := &Mandate{
		AgentID:   "exact-agent",
		Principal: map[string]any{"id": "op"},
		ExpiresAt: "2030-01-01T00:00:00Z",
		Allow: MandateAllow{
			Permissions: []Grant{
				{Effect: "read", Action: "get", System: "prod-db"},
				{Effect: "delete", Action: "drop", System: "staging"},
			},
		},
	}
	tools := []ToolMapping{
		{Name: "get-prod", Action: "get", System: "prod-db"},
		{Name: "drop-staging", Action: "drop", System: "staging"},
		// Each dimension appears above, but this exact pair never does.
		{Name: "delete-prod", Action: "delete", System: "prod-db"},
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
	want := []string{"drop|staging", "get|prod-db"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("permissions = %v, want %v; delete|prod-db must never be derived from get|prod-db + drop|staging", got, want)
	}
}

func TestValidateMandateRejectsBadGrants(t *testing.T) {
	valid := Mandate{
		AgentID:   "a",
		Principal: map[string]any{"id": "op"},
		ExpiresAt: "2030-01-01T00:00:00Z",
		Allow: MandateAllow{
			Permissions: []Grant{{Effect: "read", Action: "get", System: "db"}},
		},
	}
	if err := validateMandate(&valid); err != nil {
		t.Fatalf("valid grant mandate rejected: %v", err)
	}
	cases := map[string]func(*Mandate){
		"unknown effect":                   func(m *Mandate) { m.Allow.Permissions[0].Effect = "spedn" },
		"empty action":                     func(m *Mandate) { m.Allow.Permissions[0].Action = "" },
		"empty system":                     func(m *Mandate) { m.Allow.Permissions[0].System = "" },
		"systems and permissions together": func(m *Mandate) { m.Allow.Systems = []string{"db"} },
	}
	for name, mutate := range cases {
		m := valid
		m.Allow.Permissions = append([]Grant(nil), valid.Allow.Permissions...)
		mutate(&m)
		if err := validateMandate(&m); err == nil {
			t.Errorf("%s: validateMandate accepted, want error", name)
		}
	}
}
