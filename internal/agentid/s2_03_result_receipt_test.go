package agentid

import "testing"

// S2-03 second slice: appendDownstreamResult appends a signed `result` receipt;
// NOT exactly-once; appendDownstreamResult wired; this test calls it directly.
func TestS2_03_DownstreamResultReceipt(t *testing.T) {
	signer, _ := newSigner(t, "k")
	d, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	prof := ExampleProfile()
	prof.RequireApprovalForSideEffect = false
	prof.RequireSignedApprovals = false
	pub := signer.PublicKeys()["k"]
	w, err := NewMCPWrapper(MCPWrapperConfig{
		Chain: []Delegation{d}, RootKeyPEM: []byte(pub), Profile: prof, Signer: signer,
		Tools: []ToolMapping{{Name: "x.do", Action: "x.do", System: "sys", Stage: StageRead}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ledger := w.Ledger()
	// first receipt via Act
	if _, _, err := Act(ledger, []Delegation{d}, map[string]any{"action": "x.do", "system": "sys", "stage": StageRead}, prof, []byte(pub), ActOptions{Signer: signer}); err != nil {
		t.Fatal(err)
	}
	if len(ledger.Receipts) != 1 {
		t.Fatalf("first receipt missing: %d", len(ledger.Receipts))
	}
	first := ledger.Receipts[0]
	before := len(ledger.Receipts)
	// unit-level appendDownstreamResult (mcp downstream also calls it in S2-03)
	if err := w.appendDownstreamResult(first, "succeeded", "ok", true, false); err != nil {
		t.Fatal(err)
	}
	if len(ledger.Receipts) != before+1 {
		t.Fatalf("no second result receipt: before=%d after=%d", before, len(ledger.Receipts))
	}
	res := ledger.Receipts[len(ledger.Receipts)-1]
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

// P1 adversarial: S2-03 result receipt must NOT double-count sum_max spend.
func TestS2_03_ResultReceiptNoDoubleCount(t *testing.T) {
	signer, _ := newSigner(t, "k")
	d, _ := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}, "sum_max": []any{map[string]any{"key": "k", "value": "100.00", "currency": "USD", "path": "/attributes/amount"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	prof := ExampleProfile()
	prof.RequireApprovalForSideEffect = false
	prof.RequireSignedApprovals = false
	pub := signer.PublicKeys()["k"]
	w, _ := NewMCPWrapper(MCPWrapperConfig{Chain: []Delegation{d}, RootKeyPEM: []byte(pub), Profile: prof, Signer: signer, Tools: []ToolMapping{{Name: "x.do", Action: "x.do", System: "sys", Stage: StageRead}}})
	ledger := w.Ledger()
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageRead, "amount": 10, "currency": "USD", "budget_key": "k"}
	if _, _, err := Act(ledger, []Delegation{d}, action, prof, []byte(pub), ActOptions{Signer: signer}); err != nil {
		t.Fatal(err)
	}
	before, _ := ledger.TotalFor("/attributes/amount", "k", "", nil, "USD")
	if err := w.appendDownstreamResult(ledger.Receipts[0], "succeeded", "ok", true, false); err != nil {
		t.Fatal(err)
	}
	after, _ := ledger.TotalFor("/attributes/amount", "k", "", nil, "USD")
	if before != after {
		t.Fatalf("double count: before=%s after=%s", before, after)
	}
}
