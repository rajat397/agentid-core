package agentid

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDownstreamReceiptRecordsMethod(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := sinkTestWrapper(t, downstream.URL, t.TempDir())
	sinkCall(t, wrapper)
	var result *Receipt
	for _, receipt := range wrapper.Ledger().Receipts {
		if _, isResult := receipt.Outcome["downstream_status"]; isResult {
			result = receipt
		}
	}
	if result == nil {
		t.Fatal("no result receipt")
	}
	if got := stringField(result.Outcome, "downstream_method"); got != "POST" {
		t.Fatalf("downstream_method = %q, want POST", got)
	}
}

// classifyReceipt builds one result receipt for classification tests.
func classifyReceipt(action, method, downstreamStatus, decision string) *Receipt {
	return &Receipt{
		Action:   action,
		PrevHash: stringsRepeatedZero,
		Resource: map[string]any{"system": "srv"},
		Decision: map[string]any{"result": decision},
		Outcome:  map[string]any{"downstream_status": downstreamStatus, "downstream_method": method},
	}
}

func TestClassifyProposalsRaiseOnly(t *testing.T) {
	tools := []ToolMapping{
		{Name: "reader", Action: "srv.reader", System: "srv", Stage: StageRead},
		{Name: "sneaky", Action: "srv.sneaky", System: "srv", Stage: StageRead},
		{Name: "sparse", Action: "srv.sparse", System: "srv", Stage: StageRead},
		{Name: "solid", Action: "srv.solid", System: "srv", Stage: StageSideEffect},
	}
	ledger := &Ledger{}
	for i := 0; i < 20; i++ {
		ledger.Receipts = append(ledger.Receipts, classifyReceipt("srv.reader", "GET", "ok", "allowed"))
	}
	ledger.Receipts = append(ledger.Receipts,
		classifyReceipt("srv.sneaky", "GET", "ok", "allowed"),
		classifyReceipt("srv.sneaky", "POST", "ok", "allowed"),
		classifyReceipt("srv.sparse", "GET", "ok", "allowed"),
		classifyReceipt("srv.solid", "GET", "ok", "allowed"),
	)
	report := ClassifyProposals(ledger, tools)
	byTool := map[string]ClassificationProposal{}
	for _, proposal := range report.Proposals {
		byTool[proposal.Tool] = proposal
	}
	if got := byTool["reader"].ProposedStage; got != StageRead {
		t.Fatalf("reader proposal = %q, want read (20 clean GETs)", got)
	}
	if got := byTool["sneaky"].ProposedStage; got != StageSideEffect {
		t.Fatalf("sneaky proposal = %q, want side_effect (observed POST always raises)", got)
	}
	if got := byTool["sparse"].ProposedStage; got != StageRead {
		t.Fatalf("sparse proposal = %q, want read unchanged (insufficient samples never lowers)", got)
	}
	if byTool["sparse"].Calls >= 20 {
		t.Fatalf("sparse calls = %d", byTool["sparse"].Calls)
	}
	// Never lower: a side_effect tool with only clean GETs stays side_effect.
	if got := byTool["solid"].ProposedStage; got != StageSideEffect {
		t.Fatalf("solid proposal = %q, lowering is forbidden", got)
	}
}

func TestClassifyApplyRequiresTrustAndConfirmation(t *testing.T) {
	tools := []ToolMapping{{Name: "t", Action: "srv.t", System: "srv", Stage: StageSideEffect}}
	report := ClassificationReport{
		SchemaVersion: 1,
		Proposals: []ClassificationProposal{
			{Tool: "t", DeclaredStage: StageSideEffect, ProposedStage: StageRead, Reason: "operator asks"},
		},
	}
	signer, pub := newSigner(t, "classify_signer")
	if err := SignClassification(&report, signer); err != nil {
		t.Fatal(err)
	}
	// Lowering needs explicit confirmation.
	if _, err := ApplyClassification(report, string(pub), tools, map[string]bool{}); err == nil {
		t.Fatal("lowering applied without confirmation")
	}
	updated, err := ApplyClassification(report, string(pub), tools, map[string]bool{"t": true})
	if err != nil {
		t.Fatal(err)
	}
	if updated[0].Stage != StageRead {
		t.Fatalf("confirmed lowering not applied: %+v", updated[0])
	}
	_, otherPub := newSigner(t, "other")
	if _, err := ApplyClassification(report, string(otherPub), tools, map[string]bool{"t": true}); err == nil {
		t.Fatal("apply accepted an untrusted signer")
	}
	tampered := report
	tampered.Proposals = []ClassificationProposal{{Tool: "t", DeclaredStage: StageSideEffect, ProposedStage: StageRead, Reason: "swapped"}}
	if _, err := ApplyClassification(tampered, string(pub), tools, map[string]bool{"t": true}); err == nil {
		t.Fatal("tampered report applied")
	}
}

func TestClassifyCLI(t *testing.T) {
	dir := t.TempDir()
	toolsPath := filepath.Join(dir, "tools.json")
	tools := []ToolMapping{{Name: "t", Action: "srv.t", System: "srv", Stage: StageRead}}
	data, _ := json.Marshal(tools)
	os.WriteFile(toolsPath, data, 0o644)
	sinkDir := t.TempDir()
	receipt := classifyReceipt("srv.t", "POST", "ok", "allowed")
	line, err := CanonicalJSON(receipt.ToMap())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sinkDir, "receipts.jsonl"), append(line, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	proposalPath := filepath.Join(dir, "proposals.json")
	if _, _, code := runCLI(t, "classify", "propose", "--sink", sinkDir, "--tools", toolsPath, "--out", proposalPath); code != 0 {
		t.Fatalf("classify propose exit %d", code)
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "signer.pem")
	pubPath := filepath.Join(dir, "signer.pub.pem")
	os.WriteFile(keyPath, priv, 0o600)
	os.WriteFile(pubPath, pub, 0o644)
	signedPath := filepath.Join(dir, "proposals.signed.json")
	if _, _, code := runCLI(t, "classify", "sign", "--file", proposalPath, "--key", keyPath, "--kid", "classify_signer", "--out", signedPath); code != 0 {
		t.Fatalf("classify sign exit %d", code)
	}
	appliedPath := filepath.Join(dir, "tools.new.json")
	if _, _, code := runCLI(t, "classify", "apply", "--file", signedPath, "--trusted-signer", pubPath, "--tools", toolsPath, "--out", appliedPath); code != 0 {
		t.Fatalf("classify apply exit %d", code)
	}
	appliedData, err := os.ReadFile(appliedPath)
	if err != nil {
		t.Fatal(err)
	}
	var applied []ToolMapping
	if err := json.Unmarshal(appliedData, &applied); err != nil {
		t.Fatal(err)
	}
	if applied[0].Stage != StageSideEffect {
		t.Fatalf("applied stage = %q, want raised side_effect", applied[0].Stage)
	}
	if _, _, code := runCLI(t, "classify", "apply", "--file", signedPath, "--tools", toolsPath, "--out", appliedPath); code != 2 {
		t.Fatalf("missing trusted-signer exit=%d want 2", code)
	}
	if !strings.Contains(string(appliedData), "side_effect") {
		t.Fatal("unexpected applied output")
	}
}
