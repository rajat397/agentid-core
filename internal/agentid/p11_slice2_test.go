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
	"time"
)

// P11-R09: strict hook denial of an unmapped tool is receipted.
func TestP11HookStrictDenialReceipted(t *testing.T) {
	wrapper := hookTestWrapperStrict(t)
	adapter := &ClaudeHookAdapter{wrapper: wrapper}
	before := len(wrapper.ledger.Receipts)
	decision := adapter.Decide(context.Background(), hookInput(t, "evil_tool", 100))
	if decision.Allow {
		t.Fatalf("strict hook allowed unmapped tool: %+v", decision)
	}
	if decision.ReceiptID == "" {
		t.Fatalf("strict hook denial unreceipted: %+v", decision)
	}
	if len(wrapper.ledger.Receipts) != before+1 {
		t.Fatalf("ledger receipts = %d, want %d", len(wrapper.ledger.Receipts), before+1)
	}
	last := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	if stringField(last.Decision, "reason_code") != "denied_unknown_tool" {
		t.Fatalf("hook denial reason_code = %q", stringField(last.Decision, "reason_code"))
	}
}

// P11-R09: signer outage surfaces an unsigned denial receipt, never silence.
func TestP11SignerAbsentDenialReceipted(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	w.config.Signer = nil
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "no_such_tool", "arguments": map[string]any{}},
	})
	errResp := AsMap(resp["error"])
	if errResp == nil {
		t.Fatalf("unknown tool not denied: %v", resp)
	}
	if stringField(AsMap(errResp["data"]), "receipt_id") == "" {
		t.Fatalf("signer-absent denial carries no receipt id: %v", resp)
	}
	last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if last.Decision["signer_unavailable"] != true {
		t.Fatalf("unsigned denial not surfaced: %v", last.Decision)
	}
	if last.Signature != nil {
		t.Fatal("signer-absent receipt unexpectedly signed")
	}
}

// P11-R09: proxy wire-drift denial is receipted.
func TestP11ProxyWireDriftReceipted(t *testing.T) {
	wrapper := proxyTestWrapper(t, false)
	wrapper.config.Tools[0].ToolSchemaDigest = "pinned-schema"
	wrapper.setToolSnapshot(wrapper.config.Tools)
	proxy := NewMCPProxy(wrapper)
	proxy.mu.Lock()
	if proxy.wireSchemas == nil {
		proxy.wireSchemas = map[string]string{}
	}
	proxy.wireSchemas["purchase"] = "drifted-schema"
	proxy.mu.Unlock()
	before := len(wrapper.ledger.Receipts)
	forward, response := proxy.ProcessClient(context.Background(), []byte(
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"purchase","arguments":{"amount":100,"currency":"USD"}}}`))
	if forward {
		t.Fatalf("drifted wire schema forwarded: %s", response)
	}
	if !strings.Contains(string(response), "drift_blocked") || !strings.Contains(string(response), "receipt_id") {
		t.Fatalf("wire drift denial not coarse+receipted: %s", response)
	}
	if len(wrapper.ledger.Receipts) != before+1 {
		t.Fatalf("wire drift denial unreceipted: before=%d after=%d", before, len(wrapper.ledger.Receipts))
	}
}

type p11VerdictRow struct {
	Name       string `json:"name"`
	Executed   bool   `json:"executed"`
	ReasonCode string `json:"reason_code"`
}

// P11-R08: golden verdicts with a fixed clock; identical inputs (incl.
// after wrapper restart) produce identical verdicts.
func TestP11VerdictGoldens(t *testing.T) {
	run := func(t *testing.T) []p11VerdictRow {
		t.Helper()
		w, downstream, _ := mcpTestWrapper(t, "", nil, nil)
		fixed := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		w.config.Now = func() time.Time { return fixed }
		call := func(name string, args map[string]any) map[string]any {
			return w.HandleRPC(context.Background(), map[string]any{
				"jsonrpc": "2.0", "id": 1, "method": "tools/call",
				"params": map[string]any{"name": name, "arguments": args},
			})
		}
		var rows []p11VerdictRow
		record := func(name string, resp map[string]any, hitsBefore int64) {
			executed := atomic.LoadInt64(downstream) > hitsBefore
			code := "allowed"
			if errResp := AsMap(resp["error"]); errResp != nil {
				code = strings.TrimPrefix(stringField(errResp, "message"), "blocked: ")
			} else {
				// reason_code from the minted receipt
				last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
				code = stringField(last.Decision, "reason_code")
			}
			rows = append(rows, p11VerdictRow{Name: name, Executed: executed, ReasonCode: code})
		}
		hits := atomic.LoadInt64(downstream)
		record("allow", call("purchase_ad_credit", map[string]any{"account": "a1", "amount": 100, "currency": "USD"}), hits)
		hits = atomic.LoadInt64(downstream)
		record("over_cap_requires_approval", call("purchase_ad_credit", map[string]any{"account": "a1", "amount": 99999, "currency": "USD"}), hits)
		hits = atomic.LoadInt64(downstream)
		record("approval_required", call("purchase_ad_credit", map[string]any{"account": "a1", "amount": 600, "currency": "USD"}), hits)
		hits = atomic.LoadInt64(downstream)
		record("unknown_tool", call("no_such_tool", map[string]any{}), hits)
		// Stage ceiling (validator level, signed delegation): a read-only
		// ceiling denies a side_effect action before any execution.
		stageDeleg, stagePub := stageDelegation(t, StageRead)
		_, stageResult, aerr := Act(&Ledger{}, []Delegation{stageDeleg}, stageAction(StageSideEffect), ExampleProfile(), stagePub, ActOptions{At: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC).Format(timeLayout)})
		if aerr != nil {
			t.Fatal(aerr)
		}
		rows = append(rows, p11VerdictRow{Name: "stage_ceiling", Executed: false, ReasonCode: string(stageResult.ReasonCode)})
		return rows
	}
	first := run(t)
	second := run(t)
	if len(first) != len(second) {
		t.Fatalf("restart row count differs: %d vs %d", len(first), len(second))
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("restart nondeterminism row %d: %+v vs %+v", i, first[i], second[i])
		}
	}
	goldenPath := filepath.Join("testdata", "p11", "verdicts.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0755); err != nil {
			t.Fatal(err)
		}
		data, err := json.MarshalIndent(first, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, append(data, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	data, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var golden []p11VerdictRow
	if err := json.Unmarshal(data, &golden); err != nil {
		t.Fatal(err)
	}
	if len(golden) != len(first) {
		t.Fatalf("golden rows %d, got %d (%s)", len(golden), len(first), data)
	}
	for i := range golden {
		if golden[i] != first[i] {
			t.Fatalf("golden row %d: %+v, want %+v (regenerate UPDATE_GOLDEN=1 if intended)", i, first[i], golden[i])
		}
	}
}

// P11-R10: only allow executes, at every entrypoint; approval_required and
// deny never reach downstream.
func TestP11EntrypointMatrix(t *testing.T) {
	// MCP direct
	w, downstream, _ := mcpTestWrapper(t, "", nil, nil)
	call := func(amount any) map[string]any {
		return w.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
				"account": "a1", "amount": amount, "currency": "USD"}},
		})
	}
	if AsMap(call(100)["error"]) != nil || atomic.LoadInt64(downstream) != 1 {
		t.Fatalf("MCP allow failed: downstream=%d", atomic.LoadInt64(downstream))
	}
	if AsMap(call(99999)["error"]) == nil {
		t.Fatal("MCP over-cap allowed")
	}
	if AsMap(call(600)["error"]) == nil {
		t.Fatal("MCP approval_required executed or allowed")
	}
	if atomic.LoadInt64(downstream) != 1 {
		t.Fatalf("MCP non-allow reached downstream: %d", atomic.LoadInt64(downstream))
	}

	// Claude hook entrypoint (mapped tool through the gate)
	hookWrapper := hookTestWrapper(t, false)
	adapter := &ClaudeHookAdapter{wrapper: hookWrapper}
	allowDecision := adapter.Decide(context.Background(), hookInput(t, "purchase", 100))
	if !allowDecision.Allow {
		t.Fatalf("hook allow denied: %+v", allowDecision)
	}
	denyDecision := adapter.Decide(context.Background(), hookInput(t, "purchase", 99999))
	if denyDecision.Allow {
		t.Fatalf("hook over-cap allowed: %+v", denyDecision)
	}

	// Proxy entrypoint: deny never forwards.
	proxy := NewMCPProxy(proxyTestWrapper(t, false))
	forward, _ := proxy.ProcessClient(context.Background(), proxyCall(t, "5000.00"))
	if forward {
		t.Fatal("proxy forwarded over-cap call")
	}

	// Streamable HTTP gateway: deny never executes.
	httpWrapper, httpDownstream, _ := mcpTestWrapper(t, "", nil, nil)
	httpWrapper.SetAuthToken("mcp-token")
	gateway := NewMCPStreamableHTTPGateway(httpWrapper, "")
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"purchase_ad_credit","arguments":{"amount":99999,"currency":"USD"}}}`))
	req.Header.Set("Authorization", "Bearer mcp-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gateway.ServeHTTP(rec, req)
	if atomic.LoadInt64(httpDownstream) != 0 {
		t.Fatalf("HTTP gateway deny reached downstream: %d", atomic.LoadInt64(httpDownstream))
	}
}
