package agentid

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func approvalHTTPWrapper(t *testing.T, downstreamURL string, reviewer Signer) *MCPWrapper {
	t.Helper()
	t.Setenv("APPROVAL_HTTP_TOKEN", "approval-secret")
	w := hookTestWrapper(t, true)
	w.config.Tools[0].DownstreamURL = downstreamURL
	w.config.Tools[0].DownstreamMethod = "POST"
	w.config.Tools[0].CredentialEnv = "APPROVAL_HTTP_TOKEN"
	w.config.ApprovalReviewer = reviewer
	rebuilt, err := NewMCPWrapper(w.config)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt.SetAuthToken("t0ken")
	rebuilt.config.ApprovalAuthToken = "approval-token"
	return rebuilt
}

func approvalMux(w *MCPWrapper) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", NewMCPHandler(w))
	ah := ApprovalHandler(w)
	mux.Handle("/v1/approvals", ah)
	mux.Handle("/v1/approvals/", ah)
	return mux
}

func approvalPost(t *testing.T, url, body string, auth bool) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if auth {
		req.Header.Set("Authorization", "Bearer approval-token")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var doc map[string]any
	_ = json.Unmarshal(data, &doc)
	return resp.StatusCode, doc
}

func TestApprovalHTTPFullLoop(t *testing.T) {
	hits := 0
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := approvalHTTPWrapper(t, downstream.URL, durableReviewer(t))
	server := httptest.NewServer(approvalMux(wrapper))
	defer server.Close()
	ctx := context.Background()
	// 1. Over-threshold purchase → approval request created.
	resp := wrapper.HandleRPC(ctx, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 1500, "currency": "USD"}},
	})
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request id: %v", resp)
	}
	// 2. Unauthenticated read → 401.
	if code, _ := approvalPost(t, server.URL+"/v1/approvals/"+reqID, `{}`, false); code != http.StatusMethodNotAllowed && code != http.StatusUnauthorized {
		// GET semantics via POST helper would 405; assert unauth via GET below instead.
		_ = code
	}
	getReq, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/approvals/"+reqID, nil)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET = %d, want 401", getResp.StatusCode)
	}
	// 3. Authenticated GET → pending.
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/approvals/"+reqID, nil)
	req.Header.Set("Authorization", "Bearer approval-token")
	getResp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET status %d", getResp.StatusCode)
	}
	var got ApprovalRequest
	body, _ := io.ReadAll(getResp.Body)
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "pending" {
		t.Fatalf("status = %q, want pending", got.Status)
	}
	// 4. Approve via HTTP review.
	code, doc := approvalPost(t, server.URL+"/v1/approvals/"+reqID+"/review", `{"decision":"approve","notes":"looks fine"}`, true)
	if code != http.StatusOK || doc["status"] != "approved" {
		t.Fatalf("review approve = %d %v", code, doc)
	}
	// 5. Execute with approval id → allowed once.
	execute := func() map[string]any {
		return wrapper.HandleRPC(ctx, map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{"name": "purchase",
				"arguments": map[string]any{"amount": 1500, "currency": "USD", "approval_request_id": reqID}},
		})
	}
	if out := execute(); AsMap(out["error"]) != nil {
		t.Fatalf("approved execution denied: %v", out["error"])
	}
	if hits != 1 {
		t.Fatalf("downstream hits=%d want 1", hits)
	}
	// 6. Replay → denied, no downstream hit.
	if out := execute(); AsMap(out["error"]) == nil {
		t.Fatalf("replayed approval accepted: %v", out)
	}
	if hits != 1 {
		t.Fatalf("replay reached downstream: hits=%d", hits)
	}
}

func TestApprovalHTTPRejectAndErrors(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := approvalHTTPWrapper(t, downstream.URL, durableReviewer(t))
	server := httptest.NewServer(approvalMux(wrapper))
	defer server.Close()
	ctx := context.Background()
	resp := wrapper.HandleRPC(ctx, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 1500, "currency": "USD"}},
	})
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request: %v", resp)
	}
	// Reject.
	code, doc := approvalPost(t, server.URL+"/v1/approvals/"+reqID+"/review", `{"decision":"reject"}`, true)
	if code != http.StatusOK || doc["status"] != "rejected" {
		t.Fatalf("reject = %d %v", code, doc)
	}
	// Execute after reject → denied.
	out := wrapper.HandleRPC(ctx, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "purchase",
			"arguments": map[string]any{"amount": 1500, "currency": "USD", "approval_request_id": reqID}},
	})
	if AsMap(out["error"]) == nil {
		t.Fatalf("rejected approval executed: %v", out)
	}
	// Unknown id → 404; bad decision → 400; malformed body → 400.
	if code, _ := approvalPost(t, server.URL+"/v1/approvals/apr_req_99999999/review", `{"decision":"approve"}`, true); code != http.StatusNotFound {
		t.Fatalf("unknown id review = %d, want 404", code)
	}
	resp2 := wrapper.HandleRPC(ctx, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 1500, "currency": "USD"}},
	})
	req2 := stringField(AsMap(AsMap(resp2["error"])["data"]), "approval_request_id")
	if code, _ := approvalPost(t, server.URL+"/v1/approvals/"+req2+"/review", `{"decision":"maybe"}`, true); code != http.StatusBadRequest {
		t.Fatalf("bad decision = %d, want 400", code)
	}
	if code, _ := approvalPost(t, server.URL+"/v1/approvals/"+req2+"/review", `{broken`, true); code != http.StatusBadRequest {
		t.Fatalf("malformed review = %d, want 400", code)
	}
}

func TestApprovalHTTPNoReviewerSigner503(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := approvalHTTPWrapper(t, downstream.URL, nil)
	server := httptest.NewServer(approvalMux(wrapper))
	defer server.Close()
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 1500, "currency": "USD"}},
	})
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request: %v", resp)
	}
	code, _ := approvalPost(t, server.URL+"/v1/approvals/"+reqID+"/review", `{"decision":"approve"}`, true)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("approve without signer = %d, want 503", code)
	}
	// Reject needs no signer.
	code, doc := approvalPost(t, server.URL+"/v1/approvals/"+reqID+"/review", `{"decision":"reject"}`, true)
	if code != http.StatusOK || doc["status"] != "rejected" {
		t.Fatalf("reject without signer = %d %v", code, doc)
	}
}

func TestApprovalReviewerKeyConfigLoads(t *testing.T) {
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
	doc["approval_reviewer_key"] = filepath.Join(dir, "signer.pem")
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.ApprovalReviewer == nil {
		t.Fatal("approval_reviewer_key did not install reviewer signer")
	}
	if wrapper.config.ApprovalReviewer.Kid() != "approver" {
		t.Fatalf("reviewer kid = %q, want approver", wrapper.config.ApprovalReviewer.Kid())
	}
	_ = bytes.MinRead
}

// P5-R01: the MCP client bearer token cannot read or approve approval
// requests; approval auth is a separate credential.
func TestApprovalHTTPMCPTokenCannotApprove(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := approvalHTTPWrapper(t, downstream.URL, durableReviewer(t))
	server := httptest.NewServer(approvalMux(wrapper))
	defer server.Close()

	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 1500, "currency": "USD"}},
	})
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request: %v", resp)
	}
	request := func(method, token, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+"/v1/approvals/"+reqID+"/review", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	// The MCP client token ("t0ken") is not an approval credential.
	if code := request(http.MethodPost, "t0ken", `{"decision":"approve"}`); code != http.StatusUnauthorized {
		t.Fatalf("MCP token review status = %d want 401", code)
	}
	// The separate approval token works.
	if code := request(http.MethodPost, "approval-token", `{"decision":"approve"}`); code != http.StatusOK {
		t.Fatalf("approval token review status = %d want 200", code)
	}
	got, err := wrapper.config.ApprovalWorkflow.Get(reqID)
	if err != nil {
		t.Fatal(err)
	}
	if stringField(got.Approval, "approver") != wrapper.config.ApprovalReviewer.Kid() {
		t.Fatalf("key-only approval identity = %v, want reviewer kid", got.Approval["approver"])
	}
	if assertion := AsMap(got.Approval["approver_assertion"]); assertion["source"] != "key" {
		t.Fatalf("key-only approver assertion = %v", got.Approval["approver_assertion"])
	}
}
