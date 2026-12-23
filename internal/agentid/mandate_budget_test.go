package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// This file proves the compiled half of P2-R05: a mandate's caps reach the
// delegation as P2 `budgets` BudgetRefs, and the gate's hierarchical
// reservation store enforces them on a chain the compiler produced (never a
// hand-built one). The legacy money fields compile into the agent spend root:
//
//	<agent_id>          the agent spend root (max_amount and monthly_spend_usd
//	                    merge here, strictest amount wins)
//	<agent_id>/session  the reservation leaf of an unkeyed spending tool
//
// The root is the agent id itself so the agent cap is an ancestor of every
// budget key the agent can use; an explicit tool key outside <agent_id>/ is
// refused at compile. The shape is fixed so a mandate's spend path does not
// move when one legacy field is added or removed. It is opaque: the agent id
// is the only identity in it and no personal data is added (P2 §7).

// compileBudgetDeployment writes a mandate and tools registry, compiles them,
// and returns the output directory (and the compile error, if any).
func compileBudgetDeployment(t *testing.T, mandate map[string]any, tools []any) (string, error) {
	t.Helper()
	dir := t.TempDir()
	mandateData, err := json.Marshal(mandate)
	if err != nil {
		t.Fatal(err)
	}
	toolsData, err := json.Marshal(tools)
	if err != nil {
		t.Fatal(err)
	}
	mandatePath := filepath.Join(dir, "mandate.json")
	toolsPath := filepath.Join(dir, "tools.json")
	if err := os.WriteFile(mandatePath, mandateData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolsPath, toolsData, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	_, _, compileErr := CompileMandate(mandatePath, toolsPath, out)
	return out, compileErr
}

func mustCompileBudgetDeployment(t *testing.T, mandate map[string]any, tools []any) string {
	t.Helper()
	out, err := compileBudgetDeployment(t, mandate, tools)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return out
}

// spendMandate is a v1 mandate granting one spend action on meta-ads.
func spendMandate(agentID string, caps any) map[string]any {
	return v1Mandate(map[string]any{
		"agent_id": agentID,
		"allow": map[string]any{
			"permissions": []any{
				map[string]any{"effect": "spend", "action": "ad.credit.purchase", "system": "meta-ads"},
			},
			"caps": caps,
		},
	})
}

// spendTool is one amount-bearing tool. Stage read keeps the call out of the
// side-effect approval path: this slice is about the budget reservation.
func spendTool(downstreamURL, budgetKey string) []any {
	return []any{map[string]any{
		"name": "purchase_ad_credit", "action": "ad.credit.purchase", "system": "meta-ads",
		"resource_type": "ad_credit_account", "resource_id_field": "account",
		"allowed_args": []string{"account", "amount", "currency"},
		"stage":        "read", "provenance": "trusted", "budget_key": budgetKey,
		"credential_env": "BUDGET_COMPILE_CREDENTIAL",
		"downstream_url": downstreamURL, "downstream_method": "POST",
	}}
}

// readCompiledDelegation loads the single delegation a compile wrote.
func readCompiledDelegation(t *testing.T, out string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(out, "delegations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
	value, err := DecodeJSON([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return AsMap(value)
}

// readMCPConfigDoc reads the emitted runtime configuration.
func readMCPConfigDoc(t *testing.T, out string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	return AsMap(value)
}

// budgetRefsOf reads a delegation's constraints.budgets as typed refs.
func budgetRefsOf(t *testing.T, constraints map[string]any) []BudgetRef {
	t.Helper()
	var refs []BudgetRef
	for i, raw := range AsSlice(constraints["budgets"]) {
		entry := AsMap(raw)
		capMap := AsMap(entry["cap"])
		if entry == nil || capMap == nil {
			t.Fatalf("budgets[%d] = %v, want {key, cap}", i, raw)
		}
		amount, err := exactInt64(capMap["amount"])
		if err != nil {
			t.Fatalf("budgets[%d] amount: %v", i, err)
		}
		refs = append(refs, BudgetRef{
			Key: stringField(entry, "key"),
			Cap: BudgetCap{Amount: amount, Unit: stringField(capMap, "unit")},
		})
	}
	return refs
}

func assertBudgetRefs(t *testing.T, got, want []BudgetRef) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("budgets = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("budgets[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// A v1 caps list entry is one BudgetRef with the authored key, amount (already
// minor units) and unit; max_amount is synthesized at the agent spend root.
// Rewritten: the root used to be <agent_id>/max_amount, a leaf under the agent
// id that an explicit tool key could sit outside of.
func TestCompiledDelegationCarriesBudgetRefs(t *testing.T) {
	out := mustCompileBudgetDeployment(t,
		spendMandate("budget-agent", map[string]any{
			"max_amount": map[string]any{"value": "500.00", "currency": "USD"},
			"budgets":    []any{map[string]any{"key": "org/team", "amount": 250000, "unit": "USD"}},
		}),
		spendTool("http://127.0.0.1:19999/", ""))
	constraints := AsMap(readCompiledDelegation(t, out)["constraints"])
	assertBudgetRefs(t, budgetRefsOf(t, constraints), []BudgetRef{
		{Key: "budget-agent", Cap: BudgetCap{Amount: 50000, Unit: "USD"}},
		{Key: "org/team", Cap: BudgetCap{Amount: 250000, Unit: "USD"}},
	})
}

// monthly_spend_usd compiles into the agent spend root, the sum_max predicate
// uses the same leaf as the reservation path (one accounting identity, not two
// spellings), and an unkeyed spending tool reserves through the leaf under the
// cap. Rewritten: the caps used to live at <agent_id>/max_amount[/
// monthly_spend_usd] with the leaf below them; they now sit at the root.
func TestLegacyMonthlyCapCompilesIntoHierarchicalPath(t *testing.T) {
	out := mustCompileBudgetDeployment(t,
		spendMandate("legacy-agent", map[string]any{"monthly_spend_usd": "1000.00"}),
		spendTool("http://127.0.0.1:19999/", ""))
	constraints := AsMap(readCompiledDelegation(t, out)["constraints"])
	assertBudgetRefs(t, budgetRefsOf(t, constraints), []BudgetRef{
		{Key: "legacy-agent", Cap: BudgetCap{Amount: 100000, Unit: "USD"}},
	})
	const leaf = "legacy-agent/session"
	predicates := AsSlice(constraints["predicates"])
	if len(predicates) != 1 {
		t.Fatalf("predicates = %v, want one sum_max", predicates)
	}
	if got := stringField(AsMap(predicates[0]), "key"); got != leaf {
		t.Fatalf("sum_max key = %q, want the reservation leaf %q", got, leaf)
	}
	tools := AsSlice(readMCPConfigDoc(t, out)["tools"])
	if len(tools) != 1 {
		t.Fatalf("tools = %v", tools)
	}
	if got := stringField(AsMap(tools[0]), "budget_key"); got != leaf {
		t.Fatalf("tool budget_key = %q, want %q", got, leaf)
	}
}

// A key declared with two units - directly, or by two caps on one path - is
// refused at compile: a reservation could never compare them (P2-R10).
// Rewritten for the agent-root shape: max_amount and monthly_spend_usd now sit
// at the same key, so that case reads "declared with units"; the ancestor-path
// case uses a list cap below the root to keep the path check covered.
func TestCompileRefusesBudgetUnitConflict(t *testing.T) {
	cases := map[string]struct {
		mandate map[string]any
		want    string
	}{
		"same key, two units": {
			mandate: spendMandate("conflict-agent", map[string]any{
				"max_amount": map[string]any{"value": "500.00", "currency": "USD"},
				"budgets":    []any{map[string]any{"key": "conflict-agent", "amount": 40000, "unit": "EUR"}},
			}),
			want: `budget key "conflict-agent" is declared with units "USD" and "EUR"`,
		},
		"legacy caps share the agent root": {
			mandate: spendMandate("path-agent", map[string]any{
				"max_amount":        map[string]any{"value": "500.00", "currency": "EUR"},
				"monthly_spend_usd": "1000.00",
			}),
			want: `budget key "path-agent" is declared with units "EUR" and "USD"`,
		},
		"ancestor path, two units": {
			mandate: spendMandate("ancestor-agent", map[string]any{
				"max_amount": map[string]any{"value": "500.00", "currency": "USD"},
				"budgets":    []any{map[string]any{"key": "ancestor-agent/team", "amount": 40000, "unit": "EUR"}},
			}),
			want: "mixes units",
		},
		"max without a unit": {
			mandate: spendMandate("unit-agent", map[string]any{
				"max_amount": map[string]any{"value": "500.00"},
			}),
			want: "currency",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := compileBudgetDeployment(t, tc.mandate, spendTool("http://127.0.0.1:19999/", ""))
			if err == nil {
				t.Fatal("compile accepted the conflicting budgets")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("compile error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// withBudgetStoreDir turns on the durable hierarchical store for a compiled
// deployment (an operator setting, not part of the signed policy).
func withBudgetStoreDir(t *testing.T, out string) string {
	t.Helper()
	path := filepath.Join(out, "mcp.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["budget_store_dir"] = filepath.Join(out, "budget-store")
	patched, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func budgetDeploymentWrapper(t *testing.T, mandate map[string]any, tools []any) *MCPWrapper {
	t.Helper()
	out := mustCompileBudgetDeployment(t, mandate, tools)
	wrapper, err := LoadMCPWrapper(withBudgetStoreDir(t, out))
	if err != nil {
		t.Fatalf("load compiled deployment: %v", err)
	}
	return wrapper
}

func callCompiledTool(wrapper *MCPWrapper, name string, args map[string]any) map[string]any {
	return wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args},
	})
}

// End to end on a compiled chain: the session key sits under an ancestor cap,
// the first $2,000 call reserves and commits at that ancestor, and the next
// call is denied by the store with AT-E004 before it reaches the downstream.
func TestCompiledAncestorCapDeniesNextReservation(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"order_id":"c1"}`))
	}))
	defer server.Close()
	t.Setenv("BUDGET_COMPILE_CREDENTIAL", "compile-secret")
	// Rewritten: the budget keys now sit under the agent namespace, because
	// an explicit tool key outside <agent_id>/ is refused at compile.
	wrapper := budgetDeploymentWrapper(t,
		spendMandate("cap-agent", []any{
			map[string]any{"key": "cap-agent/org/team/agent", "amount": 200000, "unit": "USD"},
		}),
		spendTool(server.URL, "cap-agent/org/team/agent/session"))
	// Rewritten: the second call must be a DISTINCT action. An identical call
	// shares the generated action nonce and is now denied earlier as a replay
	// (P3-R05), which would mask the cap path this test is about.
	buy := func(amount int) map[string]any {
		return callCompiledTool(wrapper, "purchase_ad_credit",
			map[string]any{"account": "acme", "amount": amount, "currency": "USD"})
	}
	if resp := buy(2000); AsMap(resp["result"]) == nil {
		t.Fatalf("first $2,000 call denied: %+v", resp)
	}
	if calls.Load() != 1 {
		t.Fatalf("downstream calls = %d, want 1", calls.Load())
	}
	if got := availableAt(t, wrapper.config.BudgetStore, "cap-agent/org/team/agent"); got != 0 {
		t.Fatalf("cap-agent/org/team/agent available = %d, want 0", got)
	}
	resp := buy(1900)
	message := stringField(AsMap(resp["error"]), "message")
	if !strings.Contains(message, ChainErrBudget) || !strings.Contains(message, "would exceed its cap") {
		t.Fatalf("second call = %+v, want the store's %s over-cap denial", resp, ChainErrBudget)
	}
	if calls.Load() != 1 {
		t.Fatalf("denied call reached downstream: calls = %d", calls.Load())
	}
}

// The canonical adversarial case on a compiled chain: $2,000 caps at three
// ancestor levels cannot spend $6,000. Exactly one $2,000 call wins because
// every reservation is charged at every ancestor, not per hop.
func TestCompiledThreeHopBudgetCannotSpendSixThousand(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"order_id":"h1"}`))
	}))
	defer server.Close()
	t.Setenv("BUDGET_COMPILE_CREDENTIAL", "compile-secret")
	// Rewritten: the budget keys now sit under the agent namespace, because
	// an explicit tool key outside <agent_id>/ is refused at compile.
	wrapper := budgetDeploymentWrapper(t,
		spendMandate("hop-agent", []any{
			map[string]any{"key": "hop-agent/org", "amount": 200000, "unit": "USD"},
			map[string]any{"key": "hop-agent/org/team", "amount": 200000, "unit": "USD"},
			map[string]any{"key": "hop-agent/org/team/agent", "amount": 200000, "unit": "USD"},
		}),
		spendTool(server.URL, "hop-agent/org/team/agent/session"))
	won := 0
	// Each hop is a DISTINCT action: an identical call shares the generated
	// action nonce and is now denied earlier as a replay (P3-R05), which would
	// mask the ancestor-cap path this test is about.
	for hop := 1; hop <= 3; hop++ {
		resp := callCompiledTool(wrapper, "purchase_ad_credit",
			map[string]any{"account": "acme", "amount": 2001 - hop, "currency": "USD"})
		if AsMap(resp["result"]) != nil {
			won++
			continue
		}
		if message := stringField(AsMap(resp["error"]), "message"); !strings.Contains(message, ChainErrBudget) {
			t.Fatalf("hop %d = %+v, want %s", hop, resp, ChainErrBudget)
		}
	}
	if won != 1 {
		t.Fatalf("three $2,000 calls won %d reservations, want exactly 1 ($2,000 total, not $6,000)", won)
	}
	if calls.Load() != 1 {
		t.Fatalf("downstream calls = %d, want 1", calls.Load())
	}
	if got := availableAt(t, wrapper.config.BudgetStore, "hop-agent/org"); got != 0 {
		t.Fatalf("hop-agent/org available = %d, want 0", got)
	}
}

// The agent spend root must be an ancestor of every budget key the agent can
// use. An explicit tool key outside <agent_id>/ would escape the agent-level
// cap, so compile refuses it (clear error, fail closed); the same registry
// inside the namespace compiles.
func TestCompileRefusesToolBudgetKeyOutsideAgentNamespace(t *testing.T) {
	_, err := compileBudgetDeployment(t,
		spendMandate("ns-agent", map[string]any{
			"budgets": []any{map[string]any{"key": "org/team", "amount": 100000, "unit": "USD"}},
		}),
		spendTool("http://127.0.0.1:19999/", "org/team/session"))
	if err == nil {
		t.Fatal("compile accepted an explicit tool budget key outside the agent namespace")
	}
	if !strings.Contains(err.Error(), `"ns-agent/"`) {
		t.Fatalf("compile error = %v, want it to name the agent namespace %q", err, "ns-agent/")
	}
	if _, err := compileBudgetDeployment(t,
		spendMandate("ns-agent", map[string]any{
			"budgets": []any{map[string]any{"key": "ns-agent/team", "amount": 100000, "unit": "USD"}},
		}),
		spendTool("http://127.0.0.1:19999/", "ns-agent/team/session")); err != nil {
		t.Fatalf("compile refused a tool budget key inside the agent namespace: %v", err)
	}
}

// The agent spend cap sits at the agent root, so one reservation is charged
// against it AND the tool's own explicit key: an explicit BudgetKey can never
// step outside the agent-level cap.
func TestExplicitBudgetKeyIsChargedAgainstAgentRootCap(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"order_id":"root1"}`))
	}))
	defer server.Close()
	t.Setenv("BUDGET_COMPILE_CREDENTIAL", "compile-secret")
	wrapper := budgetDeploymentWrapper(t,
		spendMandate("root-agent", map[string]any{
			"max_amount": map[string]any{"value": "500.00", "currency": "USD"},
			"budgets":    []any{map[string]any{"key": "root-agent/spend/session", "amount": 100000, "unit": "USD"}},
		}),
		spendTool(server.URL, "root-agent/spend/session"))
	resp := callCompiledTool(wrapper, "purchase_ad_credit",
		map[string]any{"account": "acme", "amount": 200, "currency": "USD"})
	if AsMap(resp["result"]) == nil {
		t.Fatalf("call denied: %+v", resp)
	}
	if got := availableAt(t, wrapper.config.BudgetStore, "root-agent"); got != 30000 {
		t.Fatalf("agent root available = %d, want 30000: the agent cap did not cover an explicit tool key", got)
	}
	if got := availableAt(t, wrapper.config.BudgetStore, "root-agent/spend/session"); got != 80000 {
		t.Fatalf("tool key available = %d, want 80000: the tool's own cap was not charged", got)
	}
}
