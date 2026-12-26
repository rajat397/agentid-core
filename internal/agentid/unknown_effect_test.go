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

// P1-R03 runtime: a tool whose effect class is outside the mandate schema's
// closed set is never allowed. Without unknown_effect_rule it denies with a
// receipt; with the rule it routes to human review, which is not a grant.

// unknownEffectWrapper builds a wrapper whose single tool declares effect and
// whose delegation grants the (action, system) pair, so only the effect gate
// can deny the call. It returns the wrapper and a downstream call counter.
func unknownEffectWrapper(t *testing.T, effect string, rule *UnknownEffectRule, workflow bool) (*MCPWrapper, *int64) {
	t.Helper()
	t.Setenv("UNKNOWN_EFFECT_TOKEN", "secret")
	var calls int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)
	signer, pub := newSigner(t, "unknown_effect_signer")
	delegation, err := CreateDelegation(nil,
		map[string]any{"type": "human", "id": "usr"}, "effect-agent",
		map[string]any{"permissions": []any{map[string]any{
			"action": "net.fetch", "system": "egress"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	config := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "fetch", Action: "net.fetch", System: "egress",
			ResourceType: "endpoint", ResourceIDField: "url",
			AllowedArgs: []string{"url"}, Stage: StageRead, Provenance: ProvenanceTrusted,
			Effect: "write", DownstreamURL: downstream.URL, CredentialEnv: "UNKNOWN_EFFECT_TOKEN", // gate-level unknown effect injected post-construction below
		}},
		Chain: []Delegation{delegation}, Profile: mcpTestProfile(),
		RootKeyPEM: pub, Signer: signer, UnknownEffectRule: rule,
	}
	if workflow {
		config.ApprovalWorkflow = NewApprovalWorkflow()
	}
	wrapper, err := NewMCPWrapper(config)
	if err != nil {
		t.Fatal(err)
	}
	// Inject the test effect at the gate snapshot post-construction:
	// constructor/compile now refuse out-of-set effects at load (TL-E002),
	// so the gate-level unknown-effect path is exercised white-box.
	tools := wrapper.toolSnapshot()
	tools[0].Effect = effect
	wrapper.setToolSnapshot(tools)
	return wrapper, &calls
}

func callUnknownEffect(wrapper *MCPWrapper, args map[string]any) map[string]any {
	return wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "fetch", "arguments": args},
	})
}

func TestUnknownEffectWithoutRuleDeniesWithReceipt(t *testing.T) {
	wrapper, calls := unknownEffectWrapper(t, "network", nil, false)
	response := callUnknownEffect(wrapper, map[string]any{"url": "https://example.com"})
	errObject := AsMap(response["error"])
	if errObject == nil {
		t.Fatalf("unknown effect without a rule was not denied: %v", response)
	}
	if receiptID := stringField(AsMap(errObject["data"]), "receipt_id"); receiptID == "" {
		t.Fatalf("unknown-effect denial carries no receipt id: %v", response)
	}
	if atomic.LoadInt64(calls) != 0 {
		t.Fatal("unknown-effect denial reached downstream")
	}
	receipts := wrapper.Ledger().Receipts
	if len(receipts) != 1 {
		t.Fatalf("ledger receipts=%d want 1", len(receipts))
	}
	receipt := receipts[0]
	if got := stringField(receipt.Decision, "result"); got != "denied" {
		t.Fatalf("receipt result=%q want denied", got)
	}
	reason := stringField(receipt.Decision, "reason")
	if !strings.Contains(reason, "effect class") || !strings.Contains(reason, "network") {
		t.Fatalf("receipt reason=%q does not name the unknown effect", reason)
	}
	if receipt.Action != "net.fetch" || stringField(receipt.Resource, "system") != "egress" {
		t.Fatalf("receipt names the wrong tool: action=%q system=%q", receipt.Action, stringField(receipt.Resource, "system"))
	}
	if problems := wrapper.Ledger().VerifyHashes(); len(problems) > 0 {
		t.Fatalf("chain invalid after unknown-effect receipt: %v", problems)
	}
}

func TestUnknownEffectWithRuleRequiresApprovalNotAllow(t *testing.T) {
	wrapper, calls := unknownEffectWrapper(t, "network",
		&UnknownEffectRule{ApproverRole: "security-lead"}, true)
	response := callUnknownEffect(wrapper, map[string]any{"url": "https://example.com"})
	if response["result"] != nil {
		t.Fatalf("unknown effect with a rule was allowed: %v", response)
	}
	errObject := AsMap(response["error"])
	if errObject == nil || !strings.Contains(stringField(errObject, "message"), "blocked: approval_required") {
		t.Fatalf("unknown effect with a rule did not route to approval: %v", response)
	}
	requestID := stringField(AsMap(errObject["data"]), "approval_request_id")
	if requestID == "" {
		t.Fatalf("approval-required response carries no request id: %v", response)
	}
	request, err := wrapper.config.ApprovalWorkflow.Get(requestID)
	if err != nil {
		t.Fatal(err)
	}
	if request.Obligation != "unknown_effect_class" {
		t.Fatalf("approval obligation=%q want unknown_effect_class", request.Obligation)
	}
	if request.Status != "pending" {
		t.Fatalf("approval request status=%q want pending", request.Status)
	}
	if atomic.LoadInt64(calls) != 0 {
		t.Fatal("approval-required response reached downstream")
	}
}

func TestApprovedUnknownEffectStillDeniedForExecution(t *testing.T) {
	wrapper, calls := unknownEffectWrapper(t, "network",
		&UnknownEffectRule{ApproverRole: "security-lead"}, true)
	response := callUnknownEffect(wrapper, map[string]any{"url": "https://example.com"})
	requestID := stringField(AsMap(AsMap(response["error"])["data"]), "approval_request_id")
	if requestID == "" {
		t.Fatalf("no approval request created: %v", response)
	}
	reviewer, _ := newSigner(t, "unknown_effect_reviewer")
	request, err := wrapper.config.ApprovalWorkflow.Review(requestID, true, reviewer, "approved for review")
	if err != nil {
		t.Fatal(err)
	}

	response = callUnknownEffect(wrapper, map[string]any{"url": "https://example.com", "approval_request_id": requestID})
	errObject := AsMap(response["error"])
	if errObject == nil {
		t.Fatalf("approved unknown-effect request executed: %v", response)
	}
	if response["result"] != nil {
		t.Fatalf("approved unknown-effect request returned a result: %v", response)
	}
	if !strings.Contains(stringField(errObject, "message"), "approval_required") {
		t.Fatalf("denial not coarse approval_required: %v", response)
	}
	lastReceipt := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	if !strings.Contains(stringField(lastReceipt.Decision, "reason"), "does not grant") {
		t.Fatalf("receipt does not explain approval is not a grant: %v", lastReceipt.Decision)
	}
	if atomic.LoadInt64(calls) != 0 {
		t.Fatal("approved unknown-effect request reached downstream")
	}
	// The approval is not consumed: it stays available for the day the
	// effect is classified into a known class.
	after, err := wrapper.config.ApprovalWorkflow.Get(requestID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "approved" {
		t.Fatalf("approval status=%q want approved (not consumed)", after.Status)
	}
	_ = request

	// A statically supplied approval is no different: still denied.
	wrapper.config.Approval = after.Approval
	response = callUnknownEffect(wrapper, map[string]any{"url": "https://example.com"})
	if AsMap(response["error"]) == nil || atomic.LoadInt64(calls) != 0 {
		t.Fatalf("static approval bypassed the unknown-effect gate: %v", response)
	}
}

func TestKnownEffectUnaffectedByUnknownEffectGate(t *testing.T) {
	for _, effect := range []string{"", "read", "write", "spend", "deploy", "delete", "export", "privilege"} {
		t.Run("effect="+effect, func(t *testing.T) {
			wrapper, calls := unknownEffectWrapper(t, effect, nil, false)
			response := callUnknownEffect(wrapper, map[string]any{"url": "https://example.com"})
			if AsMap(response["error"]) != nil {
				t.Fatalf("known effect %q denied: %v", effect, response)
			}
			if atomic.LoadInt64(calls) != 1 {
				t.Fatalf("known effect %q did not reach downstream", effect)
			}
		})
	}
}

// The mandate's unknown_effect_rule must reach the runtime config: compiled
// into mcp.json and loaded into the wrapper that consumes it.
func TestCompileStampsUnknownEffectRuleIntoRuntimeConfig(t *testing.T) {
	dir := t.TempDir()
	tools := []any{map[string]any{
		"name": "refund_ticket", "action": "refund", "system": "zendesk",
		"resource_type": "ticket", "resource_id_field": "ticket_id",
		"allowed_args": []string{"ticket_id"}, "stage": "side_effect", "provenance": "trusted",
		"credential_env": "TEST_TOKEN", "downstream_url": "http://127.0.0.1:19998/",
		"downstream_method": "POST",
	}}
	writeFile := func(name string, v any) string {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	toolsPath := writeFile("tools.json", tools)

	compileWith := func(name string, mandate map[string]any) *MCPWrapper {
		t.Helper()
		mandatePath := writeFile(name+".json", mandate)
		out := filepath.Join(dir, name)
		if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
			t.Fatalf("compile exit %d stderr=%s", code, errOut)
		}
		raw, err := os.ReadFile(filepath.Join(out, "mcp.json"))
		if err != nil {
			t.Fatal(err)
		}
		var config map[string]any
		if err := json.Unmarshal(raw, &config); err != nil {
			t.Fatal(err)
		}
		rule := AsMap(config["unknown_effect_rule"])
		if name == "with_rule" {
			if stringField(rule, "approver_role") != "security-lead" || rule["dual"] != true {
				t.Fatalf("mcp.json unknown_effect_rule = %v, want approver_role security-lead dual true", config["unknown_effect_rule"])
			}
		} else if _, present := config["unknown_effect_rule"]; present {
			t.Fatalf("mcp.json carries unknown_effect_rule without a mandate rule: %v", config["unknown_effect_rule"])
		}
		wrapper, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
		if err != nil {
			t.Fatalf("compiled config does not load: %v", err)
		}
		return wrapper
	}

	withRule := compileWith("with_rule", v1Mandate(map[string]any{
		"unknown_effect_rule": map[string]any{"approver_role": "security-lead", "dual": true},
	}))
	if withRule.config.UnknownEffectRule == nil ||
		withRule.config.UnknownEffectRule.ApproverRole != "security-lead" ||
		!withRule.config.UnknownEffectRule.Dual {
		t.Fatalf("runtime config lost the mandate's unknown_effect_rule: %+v", withRule.config.UnknownEffectRule)
	}
	withoutRule := compileWith("without_rule", v1Mandate(nil))
	if withoutRule.config.UnknownEffectRule != nil {
		t.Fatalf("runtime config invented an unknown_effect_rule: %+v", withoutRule.config.UnknownEffectRule)
	}
}
