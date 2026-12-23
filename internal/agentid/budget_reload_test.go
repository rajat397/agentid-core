package agentid

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This file drives the reload half of P2-R05 through real compiled deployments:
// a reload reconciles the registered caps with the new signed chain, keeps the
// consumption history, and a refused reload changes nothing.

// compileBudgetInto rewrites a deployment directory from a mandate and a tools
// registry, then re-applies the operator budget store setting: compile writes
// mcp.json from scratch and does not preserve operator edits.
func compileBudgetInto(t *testing.T, out string, mandate map[string]any, tools []any) {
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
	if _, _, err := CompileMandate(mandatePath, toolsPath, out); err != nil {
		t.Fatalf("compile: %v", err)
	}
	withBudgetStoreDir(t, out)
}

// budgetDownstream is a live downstream so an allowed call returns a clean
// success instead of a transport failure.
func budgetDownstream(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"order_id":"reload1"}`))
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// A reload reconciles the registered caps with the new signed chain: a cap the
// newer mandate removed stops applying, and restoring it brings its history
// back (no laundering by remove-and-restore). A chain below the operator floor
// is refused before the budget store is touched.
func TestReloadRetiresRemovedCapsButKeepsHistory(t *testing.T) {
	t.Setenv("BUDGET_COMPILE_CREDENTIAL", "compile-secret")
	tools := spendTool(budgetDownstream(t), "reload-agent/spend/session")
	out := t.TempDir()
	compileBudgetInto(t, out, spendMandate("reload-agent", map[string]any{
		"max_amount": map[string]any{"value": "500.00", "currency": "USD"},
	}), tools)
	wrapper, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	buy := func(amount string) map[string]any {
		return callCompiledTool(wrapper, "purchase_ad_credit",
			map[string]any{"account": "acme", "amount": exactTestAmount(t, amount), "currency": "USD"})
	}
	if resp := buy("300.00"); AsMap(resp["result"]) == nil {
		t.Fatalf("first spend denied: %+v", resp)
	}

	// The newer mandate drops the agent cap and caps the tool's own key.
	compileBudgetInto(t, out, spendMandate("reload-agent", map[string]any{
		"budgets": []any{map[string]any{"key": "reload-agent/spend", "amount": 100000, "unit": "USD"}},
	}), tools)
	if err := wrapper.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if _, capped, err := wrapper.config.BudgetStore.Available("reload-agent"); err != nil || capped {
		t.Fatalf("the removed agent cap still applies after reload: capped=%v err=%v", capped, err)
	}
	// 250.00 does not fit the retired 500.00 cap's remaining 200.00, so only a
	// chain that really stopped applying it admits the call.
	if resp := buy("250.00"); AsMap(resp["result"]) == nil {
		t.Fatalf("the removed agent cap still blocked a new reservation: %+v", resp)
	}

	// Restored: the 300 spent before the removal plus the 250 spent while the
	// key was retired both count against the new cap.
	compileBudgetInto(t, out, spendMandate("reload-agent", map[string]any{
		"max_amount": map[string]any{"value": "1000.00", "currency": "USD"},
	}), tools)
	if err := wrapper.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := availableAt(t, wrapper.config.BudgetStore, "reload-agent"); got != 45000 {
		t.Fatalf("restored agent cap available = %d, want 45000 (1000.00 - 300.00 - 250.00)", got)
	}

	// A chain below the operator floor is refused before the budget store is
	// touched: if caps were reconciled first, dropping them here would retire
	// the serving cap.
	compileBudgetInto(t, out, spendMandate("reload-agent", map[string]any{}), tools)
	patchMCPConfig(t, out, func(cfg map[string]any) { cfg["mandate_floor_version"] = 2 })
	err = wrapper.Reload()
	if err == nil || !strings.Contains(err.Error(), "below the configured floor") {
		t.Fatalf("reload error = %v, want the floor refusal", err)
	}
	if got := availableAt(t, wrapper.config.BudgetStore, "reload-agent"); got != 45000 {
		t.Fatalf("a below-floor reload changed the caps: available = %d, want 45000", got)
	}
}

// A reload that is refused after its candidate was loaded must leave the
// serving chain's caps exactly as they were: the candidate load registers its
// own chain into the shared store, so a refusal has to put the serving chain
// back.
func TestRefusedReloadKeepsServingCaps(t *testing.T) {
	t.Setenv("BUDGET_COMPILE_CREDENTIAL", "compile-secret")
	tools := spendTool(budgetDownstream(t), "refuse-agent/spend/session")
	out := t.TempDir()
	compileBudgetInto(t, out, spendMandate("refuse-agent", map[string]any{
		"max_amount": map[string]any{"value": "500.00", "currency": "USD"},
	}), tools)
	wrapper, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if resp := callCompiledTool(wrapper, "purchase_ad_credit",
		map[string]any{"account": "acme", "amount": 300, "currency": "USD"}); AsMap(resp["result"]) == nil {
		t.Fatalf("first spend denied: %+v", resp)
	}

	// The newer mandate lowers the agent cap, but the reload is refused for an
	// unrelated process-owned resource (the evidence wiring keeps its paths).
	compileBudgetInto(t, out, spendMandate("refuse-agent", map[string]any{
		"max_amount": map[string]any{"value": "100.00", "currency": "USD"},
	}), tools)
	patchMCPConfig(t, out, func(cfg map[string]any) { cfg["evidence_dir"] = t.TempDir() })
	if err := wrapper.Reload(); err == nil || !strings.Contains(err.Error(), "evidence sink") {
		t.Fatalf("reload error = %v, want the evidence sink refusal", err)
	}
	if got := availableAt(t, wrapper.config.BudgetStore, "refuse-agent"); got != 20000 {
		t.Fatalf("a refused reload changed the caps: available = %d, want 20000 (500.00 - 300.00)", got)
	}
}
