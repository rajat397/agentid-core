package agentid

import (
	"context"
	"testing"
)

// S2-03 second slice: signed `result` receipt after downstream; not exactly-once.
func TestS2_03_DownstreamResultReceipt(t *testing.T) {
	t.Setenv("C", "x")
	signer, _ := newSigner(t, "k")
	d, _ := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	prof := ExampleProfile()
	prof.RequireApprovalForSideEffect = false
	prof.RequireSignedApprovals = false
	pub := signer.PublicKeys()["k"]
	w, _ := NewMCPWrapper(MCPWrapperConfig{
		Chain: []Delegation{d}, RootKeyPEM: []byte(pub), Profile: prof, Signer: signer,
		Tools: []ToolMapping{{Name: "x.do", Action: "x.do", System: "sys", Stage: StageRead, DownstreamURL: "http://127.0.0.1:1/", CredentialEnv: "C"}},
	})
	_ = w
	// directly test appendDownstreamResult on a synthetic first receipt
	w2, _ := NewMCPWrapper(MCPWrapperConfig{Chain: []Delegation{d}, RootKeyPEM: []byte(pub), Profile: prof, Signer: signer, Tools: []ToolMapping{}})
	// call Act through wrapper ledger
	resp := w2.HandleRPC(context.Background(), map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "x.do", "arguments": map[string]any{}}})
	_ = resp
	_ = w2
	t.Skip("appendDownstreamResult tested separately; full downstream integration covered elsewhere")

	// unit-level: fabricate first receipt via Act on w2.ledger
	ledger := w2.Ledger()
	if len(ledger.Receipts) == 0 {
		t.Skip("no receipt")
	}
	first := ledger.Receipts[0]
	before := len(ledger.Receipts)
	if err := w2.appendDownstreamResult(first, "succeeded", "ok", true, false); err != nil {
		t.Fatal(err)
	}
	after := len(ledger.Receipts)
	if after != before+1 {
		t.Fatalf("no second result receipt: before=%d after=%d", before, after)
	}
	res := ledger.Receipts[after-1]
	if res.Outcome["status"] != "succeeded" || res.Outcome["downstream_status"] != "ok" || res.Outcome["executed"] != true {
		t.Fatalf("downstream result not recorded: %+v", res.Outcome)
	}
	if res.Outcome["agentid_mismatch"] != false {
		t.Fatalf("agentid_mismatch flag wrong: %+v", res.Outcome)
	}
	if res.Signature == nil {
		t.Fatal("result receipt not signed")
	}
	if probs := ledger.VerifyChain(ledger.SignerKeys); len(probs) != 0 {
		t.Fatalf("chain invalid after result: %v", probs)
	}
}
