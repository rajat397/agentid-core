package agentid

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestP4CUnavailableStatusDeniesExportEffectOnMCPPath(t *testing.T) {
	t.Setenv("P4C_SECRET", "p4c-secret")
	var hits int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)

	rootSigner, rootPub := newSigner(t, "p4c_eff_root")
	leafSigner, _ := newSigner(t, "p4c_eff_leaf")
	constraints := map[string]any{"permissions": []any{map[string]any{
		"action": "support.ticket.export", "system": "zendesk"}}}
	idx0, idx1 := 0, 1
	root, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "root", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: rootSigner, NoPQ: true, ActorPublicPEM: leafPubBytes(t, leafSigner), StatusIdx: &idx0})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "leaf", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: leafSigner, NoPQ: true, Parent: &root, StatusIdx: &idx1})
	if err != nil {
		t.Fatal(err)
	}
	statusSigner, _ := newSigner(t, "p4c_eff_status")
	token := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, int(dateTimeNow().Unix()), 1)
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "export_data", Action: "support.ticket.export", System: "zendesk",
			ResourceType: "ticket", AllowedArgs: []string{"region"},
			Stage: StageRead, Effect: "export", Provenance: ProvenanceTrusted,
			DownstreamURL: downstream.URL, DownstreamMethod: "POST", CredentialEnv: "P4C_SECRET",
		}},
		Chain: []Delegation{root, leaf}, Profile: mcpTestProfile(), RootKeyPEM: rootPub, Signer: leafSigner,
		StatusToken: token, StatusKeys: statusSigner.PublicKeys(),
	})
	if err != nil {
		t.Fatal(err)
	}
	wrapper.statusLookup = func(string, int) (int, error) { return 0, errors.New("status unavailable") }

	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "export_data", "arguments": map[string]any{"region": "eu"}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("read-labelled export tool allowed under unavailable status on MCP path; resp=%v", resp)
	}
	if atomic.LoadInt64(&hits) != 0 {
		t.Fatalf("export tool reached downstream under unavailable status: hits=%d", atomic.LoadInt64(&hits))
	}
}
