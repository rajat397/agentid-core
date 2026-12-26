package agentid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// finding 4 + 3: per-surface no-downstream + no-shadow S2-01.
func s2_01MCP(t *testing.T, mode string, downstreamHit *int32) *MCPWrapper {
	t.Helper()
	signer, _ := newSigner(t, "s2key")
	d, _ := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer})
	prof := ExampleProfile()
	prof.RequireApprovalForSideEffect = true
	prof.RequireSignedApprovals = false
	w, _ := NewMCPWrapper(MCPWrapperConfig{
		Chain:      []Delegation{d},
		RootKeyPEM: mustPub(t, signer),
		Profile:    prof,
		Mode:       mode,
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
	w := s2_01MCP(t, OperatorModeShadow, &hit)
	// real spy downstream counting requests; negative control below proves it can fire.
	spy := spyServer(&hit)
	defer spy.Close()
	// rebuild wrapper with spy URL
	prof := ExampleProfile()
	prof.RequireApprovalForSideEffect = true
	prof.RequireSignedApprovals = false
	signer, _ := newSigner(t, "s2key2")
	d, _ := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	w2, _ := NewMCPWrapper(MCPWrapperConfig{
		Chain: []Delegation{d}, RootKeyPEM: mustPub(t, signer), Profile: prof, Mode: OperatorModeShadow, ShadowExpiresAt: "2999-01-01T00:00:00Z",
		Tools:  []ToolMapping{{Name: "x.do", Action: "x.do", System: "sys", Stage: StageSideEffect, DownstreamURL: spy.URL}},
		Signer: signer,
	})
	resp := w2.HandleRPC(context.Background(), map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "x.do", "arguments": map[string]any{}}})
	if resp["error"] == nil {
		t.Fatalf("shadow + side_effect no approval must block, got %+v", resp)
	}
	if atomic.LoadInt32(&hit) != 0 {
		t.Fatalf("downstream must not execute, hit=%d", hit)
	}
	_ = w
	// negative control: prove spy can fire.
	if resp, err := http.Get(spy.URL); err == nil {
		resp.Body.Close()
	}
	if atomic.LoadInt32(&hit) != 1 {
		t.Fatalf("negative control: spy should have fired once, hit=%d", hit)
	}
}

func spyServer(hit *int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hit, 1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
}

// combined shadow + allow + mutual-exclusion invalid must not forward.
func TestS2_01_NoShadow_AllowPlusRequire(t *testing.T) {
	var hit int32
	spy := spyServer(&hit)
	defer spy.Close()
	signer, _ := newSigner(t, "s2key3")
	d, _ := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	prof := ExampleProfile()
	prof.RequireApprovalForSideEffect = true
	prof.AllowUnapprovedSideEffect = true // invalid combo
	w, _ := NewMCPWrapper(MCPWrapperConfig{
		Chain: []Delegation{d}, RootKeyPEM: mustPub(t, signer), Profile: prof, Mode: OperatorModeShadow, ShadowExpiresAt: "2999-01-01T00:00:00Z",
		Tools:  []ToolMapping{{Name: "x.do", Action: "x.do", System: "sys", Stage: StageSideEffect, DownstreamURL: spy.URL}},
		Signer: signer,
	})
	resp := w.HandleRPC(context.Background(), map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "x.do", "arguments": map[string]any{}}})
	if resp["error"] == nil {
		t.Fatalf("shadow+allow+require invalid must block, got %+v", resp)
	}
	if atomic.LoadInt32(&hit) != 0 {
		t.Fatalf("must not forward, hit=%d", hit)
	}
}
