package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func durableReviewer(t *testing.T) Signer {
	t.Helper()
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewDevSigner(priv, pub, "reviewer_key")
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestDurableWorkflowSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	reviewer := durableReviewer(t)
	wf1 := NewDurableApprovalWorkflow(dir)
	req, err := wf1.Request("ad.credit.purchase", "meta-ads", "dlg_1", "envdigest123", "cosign_above", "amount over threshold")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf1.Review(req.ID, true, reviewer, "ok"); err != nil {
		t.Fatal(err)
	}
	// Simulated restart: fresh workflow over the same dir.
	wf2 := NewDurableApprovalWorkflow(dir)
	got, err := wf2.Get(req.ID)
	if err != nil {
		t.Fatalf("approved request lost across restart: %v", err)
	}
	if got.Status != "approved" || len(got.Approval) == 0 {
		t.Fatalf("restarted request state = %q approval=%v", got.Status, got.Approval)
	}
	if _, err := wf2.Consume(req.ID); err != nil {
		t.Fatalf("consume after restart: %v", err)
	}
	if _, err := wf1.Consume(req.ID); err == nil {
		t.Fatal("replay across instances accepted")
	}
	// New requests after restart must not collide with persisted ids.
	req2, err := wf2.Request("ad.credit.purchase", "meta-ads", "dlg_1", "envdigest456", "cosign_above", "again")
	if err != nil {
		t.Fatal(err)
	}
	if req2.ID == req.ID {
		t.Fatalf("request id collided after restart: %s", req2.ID)
	}
	if _, err := wf1.Get(req2.ID); err != nil {
		t.Fatalf("wf1 cannot see wf2 request (shared store): %v", err)
	}
}

func TestWrapperDurableApprovalAcrossRestart(t *testing.T) {
	t.Setenv("DURABLE_APPROVAL_TOKEN", "durable-secret")
	hits := 0
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	dir := t.TempDir()
	// buildFrom models a process restart: the same config (delegation
	// chain, signer, tools) re-read from disk, with a fresh wrapper and a
	// fresh workflow instance over the same durable dir. Regenerating the
	// delegation on "restart" would mint a new issued_at -> new leaf ID
	// and is not a restart (it made this test flake across second
	// boundaries; the approval correctly binds the delegation ID).
	buildFrom := func(base MCPWrapperConfig) *MCPWrapper {
		base.Tools[0].CredentialEnv = "DURABLE_APPROVAL_TOKEN"
		base.Tools[0].DownstreamURL = downstream.URL
		base.Tools[0].DownstreamMethod = "POST"
		base.ApprovalWorkflow = NewDurableApprovalWorkflow(dir)
		rebuilt, err := NewMCPWrapper(base)
		if err != nil {
			t.Fatal(err)
		}
		return rebuilt
	}
	build := func() *MCPWrapper {
		return buildFrom(hookTestWrapper(t, false).config)
	}
	ctx := context.Background()
	args := func(reqID string) map[string]any {
		a := map[string]any{"amount": "1500.00", "currency": "USD"}
		if reqID != "" {
			a["approval_request_id"] = reqID
		}
		return a
	}
	call := func(w *MCPWrapper, reqID string) map[string]any {
		return w.HandleRPC(ctx, map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase", "arguments": args(reqID)},
		})
	}
	w1 := build()
	resp := call(w1, "")
	errData := AsMap(AsMap(resp["error"])["data"])
	reqID := stringField(errData, "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request created: %v", resp)
	}
	if _, err := w1.config.ApprovalWorkflow.Review(reqID, true, durableReviewer(t), "approved"); err != nil {
		t.Fatal(err)
	}
	// Restart: same delegation re-read, fresh wrapper + workflow.
	w2 := buildFrom(w1.config)
	resp = call(w2, reqID)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("approved call after restart denied: %v", resp["error"])
	}
	if hits != 1 {
		t.Fatalf("downstream hits = %d, want 1", hits)
	}
	// Replay of the same approval must reject (durable used-key).
	resp = call(w2, reqID)
	if AsMap(resp["error"]) == nil {
		t.Fatalf("replayed approval accepted after restart: %v", resp)
	}
	if hits != 1 {
		t.Fatalf("replay reached downstream: hits=%d", hits)
	}
	// A genuinely RE-ISSUED delegation (new issued_at -> new leaf ID) must
	// not honor the old approval: fail closed, no downstream hit.
	w3 := build() // fresh delegation, same durable dir
	if AsMap(call(w3, reqID)["error"]) == nil {
		t.Fatal("approval accepted against a re-issued delegation")
	}
	if hits != 1 {
		t.Fatalf("re-issued delegation reached downstream: hits=%d", hits)
	}
}

func TestApprovalDirConfigLoads(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := filepath.Join(dir, "mcp.json")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	approvalDir := filepath.Join(dir, "approvals")
	doc["approval_dir"] = approvalDir
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.ApprovalWorkflow == nil {
		t.Fatal("approval_dir did not install an approval workflow")
	}
	if wrapper.config.ApprovalWorkflow.durable == nil || wrapper.config.ApprovalWorkflow.durable.Dir != approvalDir {
		t.Fatalf("workflow durable dir = %+v, want %s", wrapper.config.ApprovalWorkflow.durable, approvalDir)
	}
	if !strings.Contains(approvalDir, "approvals") {
		t.Fatal("sanity")
	}
}
