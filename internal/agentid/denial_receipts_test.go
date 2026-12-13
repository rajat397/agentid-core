package agentid

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnknownToolDenialIsReceipted(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "not_a_tool", "arguments": map[string]any{}},
	})
	errData := AsMap(AsMap(resp["error"])["data"])
	if got := intValue(AsMap(resp["error"])["code"]); got != -32601 {
		t.Fatalf("code=%d want -32601: %v", got, resp)
	}
	if stringField(errData, "receipt_id") == "" {
		t.Fatalf("unknown-tool denial carries no receipt_id: %v", resp)
	}
	receipts := wrapper.Ledger().Receipts
	if len(receipts) != 1 {
		t.Fatalf("ledger receipts=%d want 1", len(receipts))
	}
	if got := stringField(receipts[0].Decision, "result"); got != "denied" {
		t.Fatalf("decision result=%q want denied", got)
	}
	if problems := wrapper.Ledger().VerifyHashes(); len(problems) > 0 {
		t.Fatalf("chain invalid after denial receipt: %v", problems)
	}
}

func TestPolicyUnavailableDenialIsReceipted(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.SetPolicyProvider(func() (Profile, error) {
		return Profile{}, errors.New("control plane unreachable")
	})
	resp := callRPC(wrapper, 7, map[string]any{
		"amount": "100.00", "currency": "USD", "account": "acct_1",
	})
	errData := AsMap(AsMap(resp["error"])["data"])
	if stringField(errData, "receipt_id") == "" {
		t.Fatalf("policy-unavailable denial carries no receipt_id: %v", resp)
	}
	if len(wrapper.Ledger().Receipts) != 1 {
		t.Fatalf("ledger receipts=%d want 1", len(wrapper.Ledger().Receipts))
	}
	reason := stringField(wrapper.Ledger().Receipts[0].Decision, "reason")
	if !strings.Contains(reason, "policy unavailable") {
		t.Fatalf("receipt reason=%q want policy unavailable", reason)
	}
}

func TestUnknownToolDenialReachesSink(t *testing.T) {
	sinkDir := t.TempDir()
	wrapper := sinkTestWrapper(t, "http://127.0.0.1:19998/", sinkDir)
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{"name": "ghost_tool", "arguments": map[string]any{}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("ghost tool not denied: %v", resp)
	}
	data, err := os.ReadFile(filepath.Join(sinkDir, "receipts.jsonl"))
	if err != nil {
		t.Fatalf("sink missing denial receipt: %v", err)
	}
	if !strings.Contains(string(data), "unknown tool") {
		t.Fatalf("sink line missing unknown-tool reason:\n%s", data)
	}
}
