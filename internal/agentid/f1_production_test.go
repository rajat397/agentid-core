package agentid

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
)

// F1 production-scoped default-on (not ExampleProfile): production consequential
// requires approval + no opt-out + no-shadow; non-production unaffected.
func TestF1_ProductionScopedNotExampleProfile(t *testing.T) {
	var hit int32
	t.Setenv("F1_CRED", "x")
	spy := spyServer(&hit)
	defer spy.Close()

	dev, _ := newSigner(t, "f1key")
	pub := dev.PublicKeys()["f1key"]
	// production forbids *DevSigner; wrap dev as ExternalSigner.
	extSigner := NewExternalSigner("f1key", pub, func(b []byte) ([]byte, error) { v, err := dev.SignRaw(b); return []byte(v), err })

	d, _ := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: dev, NoPQ: true})

	signerFor := func(fleet string) Signer {
		if fleet == "production" {
			return extSigner
		}
		return dev
	}

	build := func(fleet string, prof Profile) *MCPWrapper {
		w, err := NewMCPWrapper(MCPWrapperConfig{
			Chain: []Delegation{d}, RootKeyPEM: []byte(pub), Profile: prof, Mode: OperatorModeEnforce,
			Fleet: fleet, Signer: signerFor(fleet), ApprovalStoreDir: t.TempDir(),
			Tools: []ToolMapping{{Name: "x.do", Action: "x.do", System: "sys", Stage: StageSideEffect, DownstreamURL: spy.URL, CredentialEnv: "F1_CRED"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	call := func(w *MCPWrapper) map[string]any {
		return w.HandleRPC(context.Background(), map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "x.do", "arguments": map[string]any{}}})
	}

	// production, default profile, no approval -> blocked, no downstream
	resp := call(build("production", ExampleProfile()))
	if resp["error"] == nil {
		t.Fatalf("production consequential no approval must block: %+v", resp)
	}
	if atomic.LoadInt32(&hit) != 0 {
		t.Fatalf("production must not execute, hit=%d", hit)
	}

	// production explicit opt-out must NOT bypass in production; NewMCPWrapper rejects it
	p := ExampleProfile()
	p.RequireApprovalForSideEffect = false
	p.AllowUnapprovedSideEffect = true
	if _, err := NewMCPWrapper(MCPWrapperConfig{Chain: []Delegation{d}, RootKeyPEM: []byte(pub), Profile: p, Fleet: "production", Signer: extSigner, Tools: []ToolMapping{{Name: "x.do", Action: "x.do", System: "sys", Stage: StageSideEffect}}}); err == nil {
		t.Fatal("production must reject allow_unapproved_side_effect")
	}
	if atomic.LoadInt32(&hit) != 0 {
		t.Fatalf("production opt-out executed downstream, hit=%d", hit)
	}

	// non-production must explicitly opt out; not unaffected by default
	pnp := ExampleProfile()
	pnp.RequireApprovalForSideEffect = false
	resp = call(build("dev", pnp))
	t.Logf("dev resp=%+v hit=%d", resp, atomic.LoadInt32(&hit))
	if atomic.LoadInt32(&hit) < 1 {
		t.Fatalf("non-production should proceed, hit=%d", hit)
	}
}

// P2 + S2-08: production rejects shadow; no-shadow tested separately in non-production.
func TestF1_ProductionShadowNoDownstream(t *testing.T) {
	var hit int32
	t.Setenv("F1_CRED", "x")
	spy := spyServer(&hit)
	defer spy.Close()
	dev, _ := newSigner(t, "f1key")
	pub := dev.PublicKeys()["f1key"]
	ext := NewExternalSigner("f1key", pub, func(b []byte) ([]byte, error) { v, err := dev.SignRaw(b); return []byte(v), err })
	d, _ := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: dev, NoPQ: true})
	prof := ExampleProfile()
	prof.RequireApprovalForSideEffect = true
	prof.RequireSignedApprovals = false
	mapping := []ToolMapping{{Name: "x.do", Action: "x.do", System: "sys", Stage: StageSideEffect, DownstreamURL: spy.URL, CredentialEnv: "F1_CRED"}}

	// production rejects shadow; no production shadow no-forward path.
	if _, err := NewMCPWrapper(MCPWrapperConfig{Chain: []Delegation{d}, RootKeyPEM: []byte(pub), Profile: prof, Mode: OperatorModeShadow, Fleet: "production", Signer: ext, Tools: mapping}); err == nil {
		t.Fatal("production must reject mode shadow")
	}
	// non-production shadow still no-downstream for S2-01 unapproved consequential.
	w, _ := NewMCPWrapper(MCPWrapperConfig{Chain: []Delegation{d}, RootKeyPEM: []byte(pub), Profile: prof, Mode: OperatorModeShadow, ShadowExpiresAt: "2999-01-01T00:00:00Z", Fleet: "dev", Signer: dev, Tools: mapping})
	resp := w.HandleRPC(context.Background(), map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "x.do", "arguments": map[string]any{}}})
	if resp["error"] == nil {
		t.Fatalf("shadow no approval must block S2-01: %+v", resp)
	}
	if atomic.LoadInt32(&hit) != 0 {
		t.Fatalf("must not forward, hit=%d", hit)
	}
}

func httpGet(url string) {
	if r, e := http.Get(url); e == nil {
		r.Body.Close()
	}
}
