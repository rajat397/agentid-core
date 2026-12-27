package agentid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// R2 slice (a): a read from an untrusted-provenance tool taints the
// principal; a later outward (export) call by the same principal is
// blocked before downstream, receipted, naming taint. Trusted-only
// control: export passes when no untrusted read was observed.
func TestTaintUntrustedReadBlocksExport(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	t.Setenv("TAINT_TEST_CREDENTIAL", "x")

	signer, pub := newSigner(t, "taint_key")
	grant := map[string]any{"permissions": []any{
		map[string]any{"action": "data.fetch", "system": "docs"},
		map[string]any{"action": "data.send", "system": "out"},
	}}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u1"}, "agent",
		grant, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	tools := []ToolMapping{
		{Name: "fetch_doc", Action: "data.fetch", System: "docs", Stage: StageRead,
			Effect: "read", Provenance: ProvenanceUntrusted, DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
		{Name: "fetch_doc_trusted", Action: "data.fetch", System: "docs", Stage: StageRead,
			Effect: "read", Provenance: ProvenanceTrusted, DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
		{Name: "send_out", Action: "data.send", System: "out", Stage: StageSideEffect,
			Effect: "export", Provenance: ProvenanceTrusted, DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
	}
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: tools, Chain: []Delegation{delegation}, Profile: mcpTestProfile(),
		RootKeyPEM: pub, Signer: signer, Mode: OperatorModeEnforce,
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(id int, tool string) map[string]any {
		request, _ := DecodeJSON(MCPRequestJSON(id, tool, map[string]any{"ref": "r1"}))
		return wrapper.HandleRPC(context.Background(), AsMap(request))
	}
	// Control: trusted read then export passes.
	if resp := call(1, "fetch_doc_trusted"); AsMap(resp["result"]) == nil {
		t.Fatalf("trusted read denied: %+v", resp)
	}
	if resp := call(2, "send_out"); AsMap(resp["result"]) == nil {
		t.Fatalf("export after trusted-only reads must pass: %+v", resp)
	}
	if calls.Load() != 2 {
		t.Fatalf("downstream calls = %d, want 2", calls.Load())
	}
	// Untrusted read taints the principal; the next export is blocked.
	if resp := call(3, "fetch_doc"); AsMap(resp["result"]) == nil {
		t.Fatalf("untrusted read denied (reads observe, they are not blocked): %+v", resp)
	}
	resp := call(4, "send_out")
	errObject := AsMap(resp["error"])
	if errObject == nil {
		t.Fatalf("export after untrusted read must be blocked, got %+v", resp)
	}
	if !strings.Contains(stringField(errObject, "message"), "taint") && !strings.Contains(stringField(AsMap(errObject["data"]), "receipt_id"), "") {
		t.Fatalf("taint block must name taint: %+v", errObject)
	}
	if calls.Load() != 3 {
		t.Fatalf("taint-blocked export reached downstream: calls = %d, want 3", calls.Load())
	}
}
