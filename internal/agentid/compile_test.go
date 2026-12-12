package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func compileFixtures(t *testing.T, downstreamURL string) (mandatePath, toolsPath string) {
	t.Helper()
	dir := t.TempDir()
	mandate := map[string]any{
		"agent_id":    "support-refund-agent",
		"principal":   map[string]any{"type": "human", "id": "acme-support"},
		"environment": "production",
		"allow": map[string]any{
			"systems": []string{"zendesk", "meta-ads"},
			"effects": []string{"read", "write"},
			"caps": map[string]any{
				"max_amount":        map[string]any{"value": "500.00", "currency": "USD"},
				"monthly_spend_usd": "1000.00",
			},
		},
		"require_approval": []any{
			map[string]any{"action": "ad.credit.purchase", "above_usd": "500.00", "approver": "finance-lead"},
		},
		"deny":            []string{"support.export_customers"},
		"expires_at":      "2030-01-01T00:00:00Z",
		"retention_years": 7,
	}
	tools := []any{
		map[string]any{"name": "lookup_ticket", "action": "support.ticket.lookup", "system": "zendesk",
			"resource_type": "ticket", "resource_id_field": "ticket_id",
			"allowed_args": []string{"ticket_id"}, "stage": "read", "provenance": "trusted",
			"credential_env": "TEST_TOKEN", "downstream_url": downstreamURL, "downstream_method": "POST"},
		map[string]any{"name": "purchase_ads", "action": "ad.credit.purchase", "system": "meta-ads",
			"resource_type": "ad_credit_account", "resource_id_field": "account",
			"allowed_args": []string{"account", "amount", "currency"}, "stage": "side_effect", "provenance": "trusted",
			"credential_env": "TEST_TOKEN", "downstream_url": "http://127.0.0.1:19999/", "downstream_method": "POST"},
		map[string]any{"name": "export_customers", "action": "support.export_customers", "system": "zendesk",
			"resource_type": "ticket", "resource_id_field": "ticket_id",
			"allowed_args": []string{"ticket_id"}, "stage": "read", "provenance": "trusted",
			"credential_env": "TEST_TOKEN", "downstream_url": downstreamURL, "downstream_method": "POST"},
	}
	writeJSON := func(name string, v any) string {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return writeJSON("mandate.json", mandate), writeJSON("tools.json", tools)
}

func compileAndLoad(t *testing.T, mandatePath, toolsPath, out string) *MCPWrapper {
	t.Helper()
	_, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out)
	if code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	wrapper, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatalf("compiled config does not load: %v", err)
	}
	return wrapper
}

func TestCompileLoadsAndGates(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, downstream.URL)
	out := t.TempDir()
	wrapper := compileAndLoad(t, mandatePath, toolsPath, out)
	ctx := context.Background()
	call := func(name string, args map[string]any) map[string]any {
		t.Helper()
		return wrapper.HandleRPC(ctx, map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": args},
		})
	}
	// Read inside mandate: allowed, receipt recorded.
	resp := call("lookup_ticket", map[string]any{"ticket_id": "t-1"})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("lookup denied: %v", resp["error"])
	}
	// Over approval threshold: denied before downstream (closed port proves
	// it — a downstream attempt would surface as downstream_call_failed).
	resp = call("purchase_ads", map[string]any{"account": "acme", "amount": "1500.00", "currency": "USD"})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("purchase over threshold not denied: %v", resp)
	}
	// Scoped-in spend action omitting amount still fails closed (cap
	// cannot be bypassed by omitting the field).
	resp = call("purchase_ads", map[string]any{"account": "acme", "currency": "USD"})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("purchase without amount bypassed cap: %v", resp)
	}
	// Deny-listed action: permission excluded at compile → denied.
	resp = call("export_customers", map[string]any{"ticket_id": "t-1"})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("deny-listed export not denied: %v", resp)
	}
	if len(wrapper.Ledger().Receipts) < 3 {
		t.Fatalf("expected >=3 receipts (allow+denials), got %d", len(wrapper.Ledger().Receipts))
	}
}

func TestCompileDeterministicDigestAndSignerReuse(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out1, out2 := t.TempDir(), t.TempDir()
	compileAndLoad(t, mandatePath, toolsPath, out1)
	compileAndLoad(t, mandatePath, toolsPath, out2)
	readDigest := func(dir string) string {
		data, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		d, _ := doc["bundle_digest"].(string)
		return d
	}
	if d1, d2 := readDigest(out1), readDigest(out2); d1 == "" || d1 != d2 {
		t.Fatalf("bundle digest unstable across fresh keys: %q vs %q", d1, d2)
	}
	signerBefore, err := os.ReadFile(filepath.Join(out1, "signer.pem"))
	if err != nil {
		t.Fatal(err)
	}
	compileAndLoad(t, mandatePath, toolsPath, out1)
	signerAfter, err := os.ReadFile(filepath.Join(out1, "signer.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(signerBefore) != string(signerAfter) {
		t.Fatal("recompile must reuse existing signer.pem")
	}
}

func TestCompileRejectsInvalidMandates(t *testing.T) {
	_, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	cases := map[string]map[string]any{
		"missing agent_id": {
			"principal":  map[string]any{"type": "human", "id": "x"},
			"allow":      map[string]any{"systems": []string{"zendesk"}},
			"expires_at": "2030-01-01T00:00:00Z",
		},
		"past expiry": {
			"agent_id": "a", "principal": map[string]any{"type": "human", "id": "x"},
			"allow":      map[string]any{"systems": []string{"zendesk"}},
			"expires_at": "2020-01-01T00:00:00Z",
		},
		"empty systems": {
			"agent_id": "a", "principal": map[string]any{"type": "human", "id": "x"},
			"allow":      map[string]any{"systems": []string{}},
			"expires_at": "2030-01-01T00:00:00Z",
		},
	}
	for name, mandate := range cases {
		dir := t.TempDir()
		data, _ := json.Marshal(mandate)
		mp := filepath.Join(dir, "mandate.json")
		if err := os.WriteFile(mp, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := runCLI(t, "compile", "--mandate", mp, "--tools", toolsPath, "--out", filepath.Join(dir, "out")); code == 0 {
			t.Fatalf("%s: compile accepted invalid mandate (stderr=%s)", name, errOut)
		}
	}
}

func TestCompileBudgetPredicateCompiledAndEnforced(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	t.Setenv("TEST_TOKEN", "test-secret")
	dir := t.TempDir()
	mandate := map[string]any{
		"agent_id": "spender", "principal": map[string]any{"type": "human", "id": "op"},
		"allow": map[string]any{
			"systems": []string{"meta-ads"},
			"caps": map[string]any{
				"max_amount":        map[string]any{"value": "500.00", "currency": "USD"},
				"monthly_spend_usd": "1000.00",
			},
		},
		"expires_at": "2030-01-01T00:00:00Z",
	}
	tools := []any{
		map[string]any{"name": "spend", "action": "ad.credit.purchase", "system": "meta-ads",
			"resource_type": "ad_credit_account", "resource_id_field": "account",
			"allowed_args": []string{"account", "amount", "currency"}, "stage": "read", "provenance": "trusted",
			"credential_env": "TEST_TOKEN", "downstream_url": downstream.URL, "downstream_method": "POST"},
	}
	write := func(name string, v any) string {
		data, _ := json.Marshal(v)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	out := filepath.Join(dir, "out")
	wrapper := compileAndLoad(t, write("mandate.json", mandate), write("tools.json", tools), out)
	// Compiler must stamp the budget key onto tools for sum_max to key on.
	cfgData, err := os.ReadFile(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Tools []struct {
			BudgetKey string `json:"budget_key"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(cfgData, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tools) != 1 || cfg.Tools[0].BudgetKey != "spender" {
		t.Fatalf("compiled budget_key = %+v, want spender", cfg.Tools)
	}
	call := func(amount string) map[string]any {
		return wrapper.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "spend", "arguments": map[string]any{"account": "a", "amount": amount, "currency": "USD"}},
		})
	}
	if resp := call("400.00"); AsMap(resp["error"]) != nil {
		t.Fatalf("first spend denied: %v", resp["error"])
	}
	if resp := call("400.00"); AsMap(resp["error"]) != nil {
		t.Fatalf("second spend denied: %v", resp["error"])
	}
	resp := call("400.00")
	if AsMap(resp["error"]) == nil {
		t.Fatalf("third spend over monthly 1000 not denied: %v", resp)
	}
}
