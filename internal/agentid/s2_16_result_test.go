package agentid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestS2_16_SchemaDriftAppendsNotExecutedResult(t *testing.T) {
	var downstreamCalls int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&downstreamCalls, 1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer downstream.Close()

	rootSigner, rootPub := newSigner(t, "w5_root")
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "usr"}, "agent", testConstraints(),
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: rootSigner})
	if err != nil {
		t.Fatal(err)
	}

	schemaV1 := map[string]any{
		"type":       "object",
		"properties": map[string]any{"ticket_id": map[string]any{"type": "string"}},
		"required":   []any{"ticket_id"},
	}
	schemaV2 := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"ticket_id": map[string]any{"type": "string"},
			"priority":  map[string]any{"type": "string"},
		},
		"required": []any{"ticket_id", "priority"},
	}
	mapping := ToolMapping{
		Name: "resolve_ticket", Action: "support.ticket.resolve", System: "zendesk", ResourceType: "ticket",
		AllowedArgs: []string{"ticket_id"}, DownstreamURL: downstream.URL, CredentialEnv: "W5_DOWNSTREAM_CREDENTIAL",
		ToolSchema: schemaV1,
	}
	t.Setenv("W5_DOWNSTREAM_CREDENTIAL", "secret")

	signer, _ := newSigner(t, "w5_receipt_signer")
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
	reviewer, _ := newSigner(t, "w5_reviewer")
	approved, err := workflow.Review(request.ID, true, reviewer, "approve schema v1")
	if err != nil {
		t.Fatal(err)
	}
	if approved.Approval["tool_schema_digest"] != schemaDigest {
		t.Fatalf("approval not bound to schema digest: %+v", approved.Approval)
	}

	mappingV2 := mapping
	mappingV2.ToolSchema = schemaV2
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
	if _, ok := response["error"].(map[string]any); !ok {
		t.Fatalf("schema drift was not denied: %+v", response)
	}
	if atomic.LoadInt64(&downstreamCalls) != 0 {
		t.Fatal("schema drift reached downstream without credential use")
	}
	if len(ledger.Receipts) != before+2 {
		t.Fatalf("schema drift did not emit act + result receipts: before=%d after=%d", before, len(ledger.Receipts))
	}
	actReceipt := ledger.Receipts[len(ledger.Receipts)-2]
	resultReceipt := ledger.Receipts[len(ledger.Receipts)-1]
	if (len(actReceipt.Signatures) == 0 && actReceipt.Signature == nil) || resultReceipt.Signature == nil {
		t.Fatal("schema-drift receipts are not signed")
	}
	if resultReceipt.Outcome["status"] != "not_executed" {
		t.Fatalf("schema-drift result status = %+v", resultReceipt.Outcome)
	}
	if resultReceipt.Outcome["downstream_status"] != "not_executed" {
		t.Fatalf("schema-drift downstream status: %+v", resultReceipt.Outcome)
	}
	if resultReceipt.Outcome["executed"] != false {
		t.Fatalf("schema-drift executed flag: %+v", resultReceipt.Outcome)
	}
	if problems := ledger.VerifyChain(nil); len(problems) > 0 {
		t.Fatalf("schema-drift receipt failed offline verification: %v", problems)
	}
}
