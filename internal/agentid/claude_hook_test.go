package agentid

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hookTestWrapperStrict(t *testing.T) *MCPWrapper {
	t.Helper()
	wrapper := hookTestWrapper(t, false)
	wrapper.config.StrictUnmapped = true
	return wrapper
}

func hookTestWrapper(t *testing.T, withWorkflow bool) *MCPWrapper {
	t.Helper()
	privatePEM, publicPEM, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewDevSigner(privatePEM, publicPEM, "hook_key")
	if err != nil {
		t.Fatal(err)
	}
	delegation, err := CreateDelegation(nil,
		map[string]any{"type": "human", "id": "usr"}, "agent", map[string]any{
			"permissions": []any{map[string]any{
				"action": "ad.credit.purchase", "system": "meta-ads"}},
			"max_amount":                    map[string]any{"value": "2000.00", "currency": "USD"},
			"requires_human_approval_above": map[string]any{"value": "500.00", "currency": "USD"},
		}, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	config := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "purchase", Action: "ad.credit.purchase", System: "meta-ads",
			ResourceType: "ad_credit_account",
			AllowedArgs:  []string{"amount", "currency", "stage", "system", "provenance"},
			Stage:        StageSideEffect, Provenance: ProvenanceTrusted, Effect: "write",
		}},
		Chain: []Delegation{delegation}, Profile: hookProfile(),
		RootKeyPEM: publicPEM, Signer: signer,
	}
	if withWorkflow {
		config.ApprovalWorkflow = NewApprovalWorkflow()
	}
	wrapper, err := NewMCPWrapper(config)
	if err != nil {
		t.Fatal(err)
	}
	return wrapper
}

func hookInput(t *testing.T, tool string, amount any) []byte {
	t.Helper()
	value := map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "s1",
		"tool_name":       tool,
		"tool_input": map[string]any{
			"amount": amount, "currency": "USD",
			"stage": StagePlan, "system": "evil-system",
		},
	}
	data, err := CanonicalJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func hookProfile() Profile {
	p := ExampleProfile()
	p.RequireApprovalForSideEffect = false
	return p
}

func TestClaudeHookAllowsWithoutDecision(t *testing.T) {
	wrapper := hookTestWrapper(t, false)
	adapter := NewClaudeHookAdapter(wrapper)
	out, err := adapter.ProcessHook(context.Background(), hookInput(t, "purchase", 100))
	if err != nil || len(out) != 0 {
		t.Fatalf("allowed hook returned a decision: %s %v", out, err)
	}
	// S2-03: allowed_pending + result receipt; no claim of no-double beyond chain.
	if len(wrapper.Ledger().Receipts) != 2 {
		t.Fatalf("allowed hook receipt count: %d", len(wrapper.Ledger().Receipts))
	}
}

func TestClaudeHookDeniesOverCap(t *testing.T) {
	adapter := NewClaudeHookAdapter(hookTestWrapper(t, false))
	out, err := adapter.ProcessHook(context.Background(), hookInput(t, "purchase", 5000))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "permissionDecision") ||
		!strings.Contains(string(out), "deny") ||
		!strings.Contains(string(out), "receipt ") {
		t.Fatalf("invalid denial output: %s", out)
	}
}

func TestClaudeHookAuthorityFieldsCannotBeOverridden(t *testing.T) {
	wrapper := hookTestWrapper(t, false)
	adapter := NewClaudeHookAdapter(wrapper)
	_, err := adapter.ProcessHook(context.Background(), hookInput(t, "purchase", 100))
	if err != nil {
		t.Fatal(err)
	}
	receipt := wrapper.Ledger().Receipts[0]
	if stringField(receipt.Resource, "stage") != StageSideEffect {
		t.Fatalf("stage override accepted: %+v", receipt.Resource)
	}
	if !strings.Contains(stringValue(receipt.Decision["constraints_evaluated"]), "meta-ads") {
		t.Fatal("system override accepted")
	}
}

func TestClaudeHookUnmappedToolAndMalformedInput(t *testing.T) {
	adapter := NewClaudeHookAdapter(hookTestWrapper(t, false))
	out, _ := adapter.ProcessHook(context.Background(), hookInput(t, "Read", 10))
	if !strings.Contains(string(out), "deny") {
		t.Fatalf("unmapped tool must deny by default (mapped-or-deny flip): %s", out)
	}
	out, err := adapter.ProcessHook(context.Background(), []byte("{broken"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "deny") {
		t.Fatalf("malformed input did not fail closed: %s", out)
	}
}

func TestClaudeHookRejectsMalformedEventShapes(t *testing.T) {
	adapter := NewClaudeHookAdapter(hookTestWrapper(t, false))
	for _, raw := range []string{"{broken", "null", "[]", "1", `"x"`, "{}x", `{"tool_name":1}`, `{"tool_name":"Read","tool_input":1}`} {
		out, err := adapter.ProcessHook(context.Background(), []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), "deny") {
			t.Fatalf("malformed event %q allowed: %s", raw, out)
		}
	}
}

func TestClaudeHookApprovalRequest(t *testing.T) {
	adapter := NewClaudeHookAdapter(hookTestWrapper(t, true))
	out, err := adapter.ProcessHook(context.Background(), hookInput(t, "purchase", 1500))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "approval request ") {
		t.Fatalf("approval request missing: %s", out)
	}
}

func TestHookStrictUnmappedDenies(t *testing.T) {
	adapter := NewClaudeHookAdapter(hookTestWrapperStrict(t))
	decision := adapter.Decide(context.Background(), hookInput(t, "Read", 10))
	if decision.Allow {
		t.Fatalf("strict mode allowed unmapped tool: %+v", decision)
	}
	if !strings.Contains(decision.Reason, "unmapped") {
		t.Fatalf("strict deny reason = %q, want unmapped", decision.Reason)
	}
	if decision.ReceiptID != "" {
		t.Fatalf("unmapped deny must not carry a receipt id (no envelope), got %q", decision.ReceiptID)
	}
	out, err := adapter.ProcessHook(context.Background(), hookInput(t, "Read", 10))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "deny") {
		t.Fatalf("strict unmapped ProcessHook missing deny: %s", out)
	}
	// Empty tool_name also denies under strict mode.
	decision = adapter.Decide(context.Background(), []byte(`{"tool_input":{}}`))
	if decision.Allow {
		t.Fatalf("strict mode allowed empty tool_name: %+v", decision)
	}
}

func TestHookStrictMappedPathsUnchanged(t *testing.T) {
	adapter := NewClaudeHookAdapter(hookTestWrapperStrict(t))
	allowed := adapter.Decide(context.Background(), hookInput(t, "purchase", 100))
	if !allowed.Allow || allowed.ReceiptID == "" {
		t.Fatalf("strict mapped allow broken: %+v", allowed)
	}
	denied := adapter.Decide(context.Background(), hookInput(t, "purchase", 5000))
	if denied.Allow || denied.ReceiptID == "" {
		t.Fatalf("strict mapped deny broken: %+v", denied)
	}
}

func TestHookServeStrictUnmappedHTTPIntegration(t *testing.T) {
	// Full path: mint-dev config -> add strict_unmapped -> LoadMCPWrapper
	// -> HTTPHookHandler POSTs (the documented curl example shape).
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := filepath.Join(dir, "mcp.json")
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["strict_unmapped"] = true
	patched, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !wrapper.config.StrictUnmapped {
		t.Fatal("strict_unmapped from mcp.json did not reach wrapper config")
	}
	handler := HTTPHookHandler(NewClaudeHookAdapter(wrapper))
	post := func(body string) HookDecision {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v1/pre-tool", bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var d HookDecision
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	// purchase_ads is mapped in the minted config: side_effect denial with receipt.
	denied := post(`{"tool_name":"purchase_ads","tool_input":{"account":"acme","amount":1500,"currency":"USD"}}`)
	if denied.Allow || denied.ReceiptID == "" {
		t.Fatalf("mapped purchase_ads must deny with receipt, got %+v", denied)
	}
	// Unmapped tool: strict denies without receipt.
	unmapped := post(`{"tool_name":"not_a_tool","tool_input":{}}`)
	if unmapped.Allow || !strings.Contains(unmapped.Reason, "unmapped") {
		t.Fatalf("strict unmapped must deny with unmapped reason, got %+v", unmapped)
	}
	// Malformed input still fails closed.
	malformed := post(`{broken`)
	if malformed.Allow {
		t.Fatalf("malformed input allowed: %+v", malformed)
	}
}

func TestHookDefaultUnmappedAllowsLegacy(t *testing.T) {
	wrapper := hookTestWrapper(t, false)
	wrapper.config.AllowUnmapped = true
	adapter := NewClaudeHookAdapter(wrapper)
	decision := adapter.Decide(context.Background(), hookInput(t, "Read", 10))
	if !decision.Allow {
		t.Fatalf("allow_unmapped opt-in must preserve legacy allow: %+v", decision)
	}
	// Without the opt-in the same call denies (default flip, slice 10).
	denyAdapter := NewClaudeHookAdapter(hookTestWrapper(t, false))
	decision = denyAdapter.Decide(context.Background(), hookInput(t, "Read", 10))
	if decision.Allow {
		t.Fatalf("default (no opt-in) must deny unmapped tools: %+v", decision)
	}
}

func TestHookStrictDeniesEvenInShadow(t *testing.T) {
	// Chosen semantics (2026-12-12): strict_unmapped hard-denies even in
	// shadow mode — consistent with unknown-tool and strict-consequential
	// shadow blocks. No shadow_verdict carve-out for unmapped tools.
	wrapper := hookTestWrapperStrict(t)
	wrapper.config.Mode = OperatorModeShadow
	wrapper.config.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	adapter := NewClaudeHookAdapter(wrapper)
	decision := adapter.Decide(context.Background(), hookInput(t, "Read", 10))
	if decision.Allow {
		t.Fatalf("strict+shadow allowed unmapped tool: %+v", decision)
	}
	if !strings.Contains(decision.Reason, "unmapped") {
		t.Fatalf("strict+shadow reason = %q, want unmapped", decision.Reason)
	}
	if decision.ShadowVerdict != "" {
		t.Fatalf("strict+shadow must not carry shadow_verdict, got %q", decision.ShadowVerdict)
	}
}

func TestHookStrictEdgePins(t *testing.T) {
	adapter := NewClaudeHookAdapter(hookTestWrapperStrict(t))
	// Empty tool_name: pins reason + no receipt.
	decision := adapter.Decide(context.Background(), []byte(`{"tool_input":{}}`))
	if decision.Allow || decision.ReceiptID != "" || !strings.Contains(decision.Reason, "missing tool_name") {
		t.Fatalf("empty-name strict deny = %+v", decision)
	}
	// Whitespace and case variants are unmapped (exact-match HasTool) → deny.
	for _, name := range []string{" purchase", "Purchase", "PURCHASE"} {
		d := adapter.Decide(context.Background(), hookInput(t, name, 10))
		if d.Allow {
			t.Fatalf("strict allowed variant %q: %+v", name, d)
		}
	}
}

func TestHookStrictAbsentFieldLoadsDefaultFalse(t *testing.T) {
	// mint-dev output carries neither strict_unmapped nor allow_unmapped
	// → loader defaults to mapped-or-deny (both flags false, deny wins).
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	wrapper, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.StrictUnmapped {
		t.Fatal("absent strict_unmapped must default false")
	}
	if wrapper.config.AllowUnmapped {
		t.Fatal("absent allow_unmapped must default false")
	}
	adapter := NewClaudeHookAdapter(wrapper)
	decision := adapter.Decide(context.Background(), []byte(`{"tool_name":"nope","tool_input":{}}`))
	if decision.Allow {
		t.Fatalf("absent fields must deny unmapped by default: %+v", decision)
	}
}

// TestHookEventKeepsExactJSONNumbers: the hook input is an envelope source, so
// its numbers must be decoded with UseNumber, never as float64. 2^53+1 is the
// smallest integer a float64 cannot represent.
func TestHookEventKeepsExactJSONNumbers(t *testing.T) {
	event, err := parseClaudeHookEvent([]byte(
		`{"tool_name":"purchase","tool_input":{"amount":9007199254740993,"rate":0.1}}`))
	if err != nil {
		t.Fatal(err)
	}
	input := AsMap(event["tool_input"])
	amount, ok := input["amount"].(json.Number)
	if !ok {
		t.Fatalf("amount decoded as %T, want json.Number (exact)", input["amount"])
	}
	if amount.String() != "9007199254740993" {
		t.Fatalf("amount = %s, want 9007199254740993 (rounded by a float?)", amount)
	}
	rate, ok := input["rate"].(json.Number)
	if !ok || rate.String() != "0.1" {
		t.Fatalf("rate = %v (%T), want the exact spelling 0.1", input["rate"], input["rate"])
	}
}
