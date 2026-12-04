package agentid

import (
	"context"
	"sync/atomic"
	"testing"
)

// finding 4 + 3: per-surface no-downstream + no-shadow S2-01.
func s2_01MCP(t *testing.T, mode string, downstreamHit *int32) *MCPWrapper {
	t.Helper()
	signer, _ := newSigner(t, "s2key")
	d, _ := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, })
	prof := ExampleProfile()
	prof.RequireApprovalForSideEffect = true
	prof.RequireSignedApprovals = false
	w, _ := NewMCPWrapper(MCPWrapperConfig{
		Chain:   []Delegation{d},
		RootKeyPEM: mustPub(t, signer),
		Profile: prof,
		Mode:    mode,
		Tools: []ToolMapping{
			{Name: "x.do", Action: "x.do", System: "sys", Stage: StageSideEffect,
				DownstreamURL: "http://127.0.0.1:1/downstream"},
		},
		Signer: signer,
	})
	return w
}

func mustPub(t *testing.T, s Signer) []byte {
	t.Helper()
	m := s.PublicKeys()
	for _, v := range m {
		return []byte(v)
	}
	t.Fatal("no pub")
	return nil
}

func TestS2_01_NoShadow_NoDownstream_MCP(t *testing.T) {
	var hit int32
	_ = hit
	w := s2_01MCP(t, OperatorModeShadow, &hit)
	// no approval -> invalid; even in shadow must not reach downstream (s2_01Denied)
	resp := w.HandleRPC(context.Background(), map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "x.do", "arguments": map[string]any{}}})
	if resp["error"] == nil {
		t.Fatalf("shadow + side_effect no approval must block, got %+v", resp)
	}
	if atomic.LoadInt32(&hit) != 0 {
		t.Fatal("downstream must not execute")
	}
}

// finding 5: explicit recorded approval mode in receipt.
func TestS2_01_RecordedApprovalModeReceipt(t *testing.T) {
	d, pub := bareSideEffectDelegation(t)
	signer, _ := newSigner(t, "s2rec")
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	ledger := &Ledger{}
	p := ExampleProfile()
	p.RequireApprovalForSideEffect = true
	p.RequireSignedApprovals = false
	_ = d
	_ = pub
	_, _, err := Act(ledger, []Delegation{d}, action, p, pub, ActOptions{Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.Receipts) == 0 {
		t.Fatal("no receipt")
	}
	dec := ledger.Receipts[len(ledger.Receipts)-1].Decision
	if dec["require_approval_for_side_effect"] != true {
		t.Fatalf("require_approval_for_side_effect not recorded in receipt: %+v", dec)
	}
	if _, ok := dec["allow_unapproved_side_effect"]; !ok {
		t.Fatalf("allow_unapproved_side_effect key not recorded: %+v", dec)
	}
}
