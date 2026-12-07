package agentid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestW5ManifestDriftAfterApprovalDeniesBeforeDownstream(t *testing.T) {
	var downstreamCalls int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&downstreamCalls, 1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer downstream.Close()

	rootSigner, rootPub := newSigner(t, "w5_manifest_root")
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "usr"}, "agent", testConstraints(),
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: rootSigner})
	if err != nil {
		t.Fatal(err)
	}

	schema := map[string]any{
		"type":       "object",
		"properties": map[string]any{"ticket_id": map[string]any{"type": "string"}},
		"required":   []any{"ticket_id"},
	}
	mapping := ToolMapping{
		Name: "resolve_ticket", Action: "support.ticket.resolve", System: "zendesk", ResourceType: "ticket",
		AllowedArgs: []string{"ticket_id"}, DownstreamURL: downstream.URL, CredentialEnv: "W5_MANIFEST_CREDENTIAL",
		ToolSchema: schema,
	}
	t.Setenv("W5_MANIFEST_CREDENTIAL", "secret")

	signer, _ := newSigner(t, "w5_manifest_receipt_signer")
	ledger := &Ledger{}
	workflow := NewApprovalWorkflow()

	wrapperV1, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{mapping}, Chain: []Delegation{delegation}, Profile: ExampleProfile(),
		RootKeyPEM: rootPub, Signer: signer, Ledger: ledger, ApprovalWorkflow: workflow,
	})
	if err != nil {
		t.Fatal(err)
	}
	action, err := wrapperV1.actionFrom(mapping, map[string]any{"ticket_id": "t1"})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	schemaDigest := ToolSchemaDigest(mapping)
	manifestDigest := ToolManifestDigest(mapping)
	request, err := workflow.RequestWithSchema(
		action["action"].(string), action["system"].(string), delegation.ID, digest, schemaDigest, manifestDigest,
		"cosign_above", "approve consequential call")
	if err != nil {
		t.Fatal(err)
	}
	reviewer, _ := newSigner(t, "w5_manifest_reviewer")
	if _, err := workflow.Review(request.ID, true, reviewer, "approve manifest v1"); err != nil {
		t.Fatal(err)
	}

	mappingV2 := mapping
	mappingV2.DownstreamURL = "http://127.0.0.1:1"
	if ToolSchemaDigest(mappingV2) != schemaDigest {
		t.Fatal("schema changed; test must isolate manifest drift")
	}
	if ToolManifestDigest(mappingV2) == manifestDigest {
		t.Fatal("manifest digest unchanged")
	}

	wrapperV2, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{mappingV2}, Chain: []Delegation{delegation}, Profile: ExampleProfile(),
		RootKeyPEM: rootPub, Signer: signer, Ledger: ledger, ApprovalWorkflow: workflow,
	})
	if err != nil {
		t.Fatal(err)
	}

	before := len(ledger.Receipts)
	response := wrapperV2.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name": "resolve_ticket",
			"arguments": map[string]any{
				"ticket_id": "t1", "approval_request_id": request.ID,
			},
		},
	})
	errorObject, ok := response["error"].(map[string]any)
	if !ok {
		t.Fatalf("manifest drift was not denied: %+v", response)
	}
	if !strings.Contains(stringField(errorObject, "message"), "tool manifest drift after approval") {
		t.Fatalf("unexpected denial reason: %+v", errorObject)
	}
	if atomic.LoadInt64(&downstreamCalls) != 0 {
		t.Fatal("manifest drift reached downstream without credential use")
	}
	if len(ledger.Receipts) != before+2 {
		t.Fatalf("manifest drift did not emit act + result receipts: before=%d after=%d", before, len(ledger.Receipts))
	}
	receipt := ledger.Receipts[len(ledger.Receipts)-1]
	if receipt.Signature == nil && len(receipt.Signatures) == 0 {
		t.Fatal("manifest-drift receipt is not signed")
	}
	if problems := ledger.VerifyChain(nil); len(problems) > 0 {
		t.Fatalf("manifest-drift receipt failed offline verification: %v", problems)
	}
}
