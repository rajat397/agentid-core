package agentid

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/rajat397/agentid-core/attest"
)

type W5DemoResult struct {
	OutDir          string
	ApprovalID      string
	SchemaDigest    string
	ManifestDigest  string
	DeniedReceiptID string
	BundlePath      string
	Verified        bool
}

func makeW5DemoSigner(kid string) (Signer, []byte, error) {
	privatePEM, publicPEM, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	signer, err := NewDevSigner(privatePEM, publicPEM, kid)
	if err != nil {
		return nil, nil, err
	}
	return signer, publicPEM, nil
}

func RunW5Demo(outDir string) (*W5DemoResult, error) {
	if outDir == "" {
		return nil, fmt.Errorf("output directory is required")
	}
	if err := os.MkdirAll(outDir, 0700); err != nil {
		return nil, err
	}

	rootSigner, rootPub, err := makeW5DemoSigner("w5_demo_root")
	if err != nil {
		return nil, err
	}
	receiptSigner, _, err := makeW5DemoSigner("w5_demo_receipt")
	if err != nil {
		return nil, err
	}
	reviewer, reviewerPub, err := makeW5DemoSigner("w5_demo_reviewer")
	if err != nil {
		return nil, err
	}

	delegation, err := CreateDelegation(nil,
		map[string]any{"type": "human", "id": "w5-demo|operator"},
		"w5-demo-agent",
		map[string]any{
			"permissions":                   []any{map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}},
			"max_amount":                    map[string]any{"value": "2000.00", "currency": "USD"},
			"requires_human_approval_above": map[string]any{"value": "500.00", "currency": "USD"},
		},
		dateTimeNow().Add(30*time.Minute).Format(timeLayout),
		DelegationOptions{
			Signer: rootSigner,
			Attestor: attest.DevAttestor{
				SPIFFEID:  "spiffe://w5-demo/agent",
				PublicKey: rootPub,
			},
			ActorPublicPEM: rootPub,
		})
	if err != nil {
		return nil, err
	}

	schemaV1 := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"amount":   map[string]any{"type": "number"},
			"currency": map[string]any{"type": "string"},
		},
		"required": []any{"amount", "currency"},
	}
	mapping := ToolMapping{
		Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
		ResourceType: "ad_credit_account", AllowedArgs: []string{"amount", "currency"},
		Stage: StageSideEffect, Provenance: ProvenanceTrusted,
		ToolSchema: schemaV1, DownstreamURL: "http://127.0.0.1:1", CredentialEnv: "AGENTID_W5_DEMO_TOKEN",
	}
	ledger := &Ledger{}
	workflow := NewApprovalWorkflow()
	wrapperV1, err := NewMCPWrapper(MCPWrapperConfig{
		Mode: OperatorModeEnforce, Tools: []ToolMapping{mapping},
		Chain: []Delegation{delegation}, Profile: ExampleProfile(),
		RootKeyPEM: rootPub, Signer: receiptSigner, Ledger: ledger, ApprovalWorkflow: workflow,
	})
	if err != nil {
		return nil, err
	}

	requestResponse := wrapperV1.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name": "purchase_ad_credit",
			"arguments": map[string]any{
				"amount": 2000, "currency": "USD",
			},
		},
	})
	errorObject := AsMap(requestResponse["error"])
	approvalID := stringField(AsMap(errorObject["data"]), "approval_request_id")
	if approvalID == "" {
		return nil, fmt.Errorf("approval request was not raised: %v", requestResponse)
	}
	approved, err := workflow.Review(approvalID, true, reviewer, "approve schema v1")
	if err != nil {
		return nil, err
	}
	if err := VerifyApprovalSignature(approved.Approval); err != nil {
		return nil, err
	}
	schemaDigest := ToolSchemaDigest(mapping)
	manifestDigest := ToolManifestDigest(mapping)

	schemaV2 := map[string]any{}
	for key, value := range schemaV1 {
		schemaV2[key] = value
	}
	properties := map[string]any{}
	for key, value := range AsMap(schemaV1["properties"]) {
		properties[key] = value
	}
	properties["priority"] = map[string]any{"type": "string"}
	schemaV2["properties"] = properties
	schemaV2["required"] = []any{"amount", "currency", "priority"}
	mappingV2 := mapping
	mappingV2.ToolSchema = schemaV2
	wrapperV2, err := NewMCPWrapper(MCPWrapperConfig{
		Mode: OperatorModeEnforce, Tools: []ToolMapping{mappingV2},
		Chain: []Delegation{delegation}, Profile: ExampleProfile(),
		RootKeyPEM: rootPub, Signer: receiptSigner, Ledger: ledger, ApprovalWorkflow: workflow,
	})
	if err != nil {
		return nil, err
	}

	blocked := wrapperV2.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name": "purchase_ad_credit",
			"arguments": map[string]any{
				"amount": 2000, "currency": "USD", "approval_request_id": approvalID,
			},
		},
	})
	blockedError := AsMap(blocked["error"])
	if stringField(blockedError, "message") != "tool schema drift after approval" {
		return nil, fmt.Errorf("expected schema drift denial, got %v", blockedError)
	}
	if len(ledger.Receipts) == 0 {
		return nil, fmt.Errorf("no receipt emitted")
	}
	receipt := ledger.Receipts[len(ledger.Receipts)-1]
	if problems := ledger.VerifyChain(nil); len(problems) > 0 {
		return nil, fmt.Errorf("receipt chain failed verification: %v", problems)
	}

	bundle, err := BuildEvidenceBundle("w5-demo", ledger, []Delegation{delegation}, ExampleProfile(),
		nil, nil, map[string]string{reviewer.Kid(): string(reviewerPub)})
	if err != nil {
		return nil, err
	}
	if problems := VerifyEvidenceBundle(bundle); len(problems) > 0 {
		return nil, fmt.Errorf("evidence bundle failed verification: %v", problems)
	}

	bundlePath := filepath.Join(outDir, "evidence-bundle.json")
	data, err := json.MarshalIndent(bundle.ToMap(), "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(bundlePath, data, 0600); err != nil {
		return nil, err
	}
	receiptPath := filepath.Join(outDir, "receipt.json")
	receiptData, err := json.MarshalIndent(receipt.ToMap(), "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(receiptPath, receiptData, 0600); err != nil {
		return nil, err
	}

	return &W5DemoResult{
		OutDir: outDir, ApprovalID: approvalID, SchemaDigest: schemaDigest,
		ManifestDigest: manifestDigest, DeniedReceiptID: receipt.ID,
		BundlePath: bundlePath, Verified: true,
	}, nil
}

func cmdW5Demo(args []string, stdout, stderr io.Writer) int {
	outDir := ""
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--out" {
			outDir = args[i+1]
			i++
		}
	}
	if outDir == "" {
		fmt.Fprintln(stderr, "usage: agentid w5-demo --out <directory>")
		return 2
	}
	result, err := RunW5Demo(outDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "W5 schema-drift proof\n")
	fmt.Fprintf(stdout, "approval=%s\n", result.ApprovalID)
	fmt.Fprintf(stdout, "schema_digest=%s\n", result.SchemaDigest)
	fmt.Fprintf(stdout, "manifest_digest=%s\n", result.ManifestDigest)
	fmt.Fprintf(stdout, "denied_receipt=%s\n", result.DeniedReceiptID)
	fmt.Fprintf(stdout, "offline_verify=%v\n", result.Verified)
	fmt.Fprintf(stdout, "bundle=%s\n", result.BundlePath)
	return 0
}
