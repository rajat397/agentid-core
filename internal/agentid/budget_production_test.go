package agentid

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Founder decision 1 (P3-R08 closure): production consequential spend REQUIRES
// a durable budget store. A spend-capable production gate (Fleet "production"
// whose chain carries budget refs or a sum_max predicate, or whose tools carry
// a budget key) without a store must fail closed at load, not silently rely on
// predicates alone. Non-production (local/demo fleet semantics) and
// production gates with no spend authority keep loading without a store.

// productionTestWrapper builds one production gate with the given chain
// constraints and tools, no budget store, and returns the wrapper or load err.
func productionGate(t *testing.T, constraints map[string]any, tools []ToolMapping) (*MCPWrapper, error) {
	t.Helper()
	dev, pub := newSigner(t, "prod_gate_key")
	ext := NewExternalSigner("prod_gate_key", string(pub), func(b []byte) ([]byte, error) {
		v, err := dev.SignRaw(b)
		return []byte(v), err
	})
	d, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: dev, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	return NewMCPWrapper(MCPWrapperConfig{
		Chain: []Delegation{d}, RootKeyPEM: pub, Profile: ExampleProfile(),
		Mode: OperatorModeEnforce, Fleet: "production", Signer: ext, Tools: tools,
		ApprovalStoreDir: t.TempDir(), // satisfy CN-E007; these tests target the budget rule
	})
}

func TestProductionSpendCapableGateWithoutStoreFailsClosedAtLoad(t *testing.T) {
	grant := map[string]any{"permissions": []any{
		map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}}}
	spendTool := []ToolMapping{{Name: "purchase", Action: "ad.credit.purchase", System: "meta-ads",
		AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect, BudgetKey: "org/team/agent/session"}}

	t.Run("chain budgets without a store", func(t *testing.T) {
		c := map[string]any{"permissions": grant["permissions"],
			"budgets": []any{budgetEntry("org/team/agent", 100000)}}
		if _, err := productionGate(t, c, spendTool); err == nil {
			t.Fatal("production gate with chain budgets and no durable store loaded; want fail-closed load error")
		}
	})
	t.Run("sum_max predicate without a store", func(t *testing.T) {
		c := map[string]any{"permissions": grant["permissions"],
			"predicates": []any{map[string]any{"type": "sum_max", "path": "/attributes/amount",
				"max": "1000.00", "key": "org/team/agent/session"}}}
		if _, err := productionGate(t, c, spendTool); err == nil {
			t.Fatal("production gate with a sum_max predicate and no durable store loaded; want fail-closed load error")
		}
	})
	t.Run("budget-key tool without chain budgets", func(t *testing.T) {
		if _, err := productionGate(t, grant, spendTool); err == nil {
			t.Fatal("production gate with a budget-key tool and no durable store loaded; want fail-closed load error")
		}
	})
	t.Run("amount-accepting tool without a budget key", func(t *testing.T) {
		tools := []ToolMapping{{Name: "purchase", Action: "ad.credit.purchase", System: "meta-ads",
			AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect}}
		if _, err := productionGate(t, grant, tools); err == nil {
			t.Fatal("production gate with an amount-accepting tool and no durable store loaded; want fail-closed load error")
		}
	})
	t.Run("production gate with a store still loads", func(t *testing.T) {
		// Positive control for the same spend-capable shape: a configured
		// durable store satisfies the rule.
		dev, pub := newSigner(t, "prod_gate_key2")
		ext := NewExternalSigner("prod_gate_key2", string(pub), func(b []byte) ([]byte, error) {
			v, err := dev.SignRaw(b)
			return []byte(v), err
		})
		c := map[string]any{"permissions": grant["permissions"],
			"budgets": []any{budgetEntry("org/team/agent", 100000)}}
		d, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
			c, "2030-01-01T00:00:00Z", DelegationOptions{Signer: dev, NoPQ: true})
		if err != nil {
			t.Fatal(err)
		}
		store := openTestBudgetStore(t)
		w, err := NewMCPWrapper(MCPWrapperConfig{
			Chain: []Delegation{d}, RootKeyPEM: pub, Profile: mcpTestProfile(),
			Mode: OperatorModeEnforce, Fleet: "production", Signer: ext, Tools: spendTool,
			BudgetStore: store, ApprovalStoreDir: t.TempDir(),
		})
		if err != nil {
			t.Fatalf("production spend gate with a durable store must load: %v", err)
		}
		if w == nil {
			t.Fatal("nil wrapper")
		}
	})
}

func TestProductionGateWithoutSpendAuthorityLoadsWithoutStore(t *testing.T) {
	// Unrelated non-spend production deployments are not broken: no budgets,
	// no sum_max, no budget-key tool.
	c := map[string]any{"permissions": []any{
		map[string]any{"action": "support.ticket.lookup", "system": "zendesk"}}}
	tools := []ToolMapping{{Name: "lookup", Action: "support.ticket.lookup", System: "zendesk",
		Stage: StageRead, Provenance: ProvenanceTrusted}}
	w, err := productionGate(t, c, tools)
	if err != nil {
		t.Fatalf("non-spend production gate must load without a budget store: %v", err)
	}
	if w == nil {
		t.Fatal("nil wrapper")
	}
}

func TestNonProductionSpendGateKeepsLocalPathWithoutStore(t *testing.T) {
	// Existing product semantics distinguish local/demo fleets (Fleet is not
	// exactly "production"): the predicates-only local path stays available.
	dev, pub := newSigner(t, "local_gate_key")
	c := map[string]any{"permissions": []any{
		map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}},
		"budgets": []any{budgetEntry("org/team/agent", 100000)}}
	d, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		c, "2030-01-01T00:00:00Z", DelegationOptions{Signer: dev, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewMCPWrapper(MCPWrapperConfig{
		Chain: []Delegation{d}, RootKeyPEM: pub, Profile: mcpTestProfile(),
		Fleet: "dev", Signer: dev,
		Tools: []ToolMapping{{Name: "purchase", Action: "ad.credit.purchase", System: "meta-ads",
			AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect, BudgetKey: "org/team/agent/session"}},
	})
	if err != nil {
		t.Fatalf("non-production spend gate must keep the local predicates-only path: %v", err)
	}
	if w == nil {
		t.Fatal("nil wrapper")
	}
}

// The decision-time backstop: even if a spend shape reaches a loaded
// production wrapper without a store (reload races, hand-built configs), a
// spending action is denied at the reservation step, never silently passed.
func TestProductionSpendWithoutStoreDeniedAtReserve(t *testing.T) {
	var calls atomic.Int32
	t.Setenv("PROD_SPEND_CRED", "x")
	spy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer spy.Close()

	// Chain without budgets/sum_max and a tool with no budget key and no
	// amount argument load fine in production (no spend authority); the
	// spending shape is simulated by reserving directly, as a hand-built or
	// reload-raced config could present it.
	c := map[string]any{"permissions": []any{
		map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}}}
	dev, pub := newSigner(t, "prod_spend_key")
	ext := NewExternalSigner("prod_spend_key", string(pub), func(b []byte) ([]byte, error) {
		v, err := dev.SignRaw(b)
		return []byte(v), err
	})
	d, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		c, "2030-01-01T00:00:00Z", DelegationOptions{Signer: dev, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewMCPWrapper(MCPWrapperConfig{
		Chain: []Delegation{d}, RootKeyPEM: pub, Profile: mcpTestProfile(),
		Mode: OperatorModeEnforce, Fleet: "production", Signer: ext, ApprovalStoreDir: t.TempDir(),
		Tools: []ToolMapping{{Name: "purchase", Action: "ad.credit.purchase", System: "meta-ads",
			AllowedArgs: []string{"currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, DownstreamURL: spy.URL, CredentialEnv: "PROD_SPEND_CRED"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := w.reserveActionBudget(map[string]any{
		"budget_key": "org/team/agent/session", "amount": jsonNumberOf("10.00"), "currency": "USD",
	})
	if err == nil {
		t.Fatalf("production spend without a store was allowed (reservation=%v); want fail-closed denial", reservation)
	}
	if !strings.Contains(err.Error(), "budget") {
		t.Fatalf("denial does not name the budget store rule: %v", err)
	}
	// A spend-free production action is not a budget decision.
	reservation, err = w.reserveActionBudget(map[string]any{})
	if err != nil || reservation != nil {
		t.Fatalf("spend-free production action = (%v, %v), want (nil, nil)", reservation, err)
	}
}

func jsonNumberOf(text string) any {
	v, err := DecodeJSON([]byte(text))
	if err != nil {
		panic(err)
	}
	return v
}
