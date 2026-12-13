package agentid

import (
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

func TestSlackNotifierPostsRequestSummary(t *testing.T) {
	var gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	notifier := &SlackWebhookNotifier{URL: server.URL}
	req := &ApprovalRequest{
		ID: "apr_req_00000007", Action: "ad.credit.purchase", System: "meta-ads",
		Reason: "blocked: stage=side_effect requires approval (no approval supplied)",
	}
	if err := notifier.Notify(req); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"apr_req_00000007", "ad.credit.purchase", "meta-ads"} {
		if !strings.Contains(gotBody, want) {
			t.Fatalf("slack payload missing %q: %s", want, gotBody)
		}
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(gotBody), &payload); err != nil {
		t.Fatalf("payload not JSON: %v", err)
	}
	if _, ok := payload["text"]; !ok {
		t.Fatalf("payload missing text field: %s", gotBody)
	}
}

func TestWrapperNotifiesOnApprovalRequest(t *testing.T) {
	notified := 0
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		notified++
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	t.Setenv("APPROVAL_HTTP_TOKEN", "approval-secret")
	w := hookTestWrapper(t, true)
	w.config.Tools[0].DownstreamURL = downstream.URL
	w.config.Tools[0].DownstreamMethod = "POST"
	w.config.Tools[0].CredentialEnv = "APPROVAL_HTTP_TOKEN"
	w.config.ApprovalNotifier = &SlackWebhookNotifier{URL: hook.URL}
	wrapper, err := NewMCPWrapper(w.config)
	if err != nil {
		t.Fatal(err)
	}
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": "1500.00", "currency": "USD"}},
	})
	errData := AsMap(AsMap(resp["error"])["data"])
	if stringField(errData, "approval_request_id") == "" {
		t.Fatalf("no approval request created: %v", resp)
	}
	if notified != 1 {
		t.Fatalf("notifier calls=%d want 1", notified)
	}
}

func TestWrapperNotifierFailureDoesNotBlockRequest(t *testing.T) {
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer hook.Close()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	t.Setenv("APPROVAL_HTTP_TOKEN", "approval-secret")
	w := hookTestWrapper(t, true)
	w.config.Tools[0].DownstreamURL = downstream.URL
	w.config.Tools[0].DownstreamMethod = "POST"
	w.config.Tools[0].CredentialEnv = "APPROVAL_HTTP_TOKEN"
	w.config.ApprovalNotifier = &SlackWebhookNotifier{URL: hook.URL}
	wrapper, err := NewMCPWrapper(w.config)
	if err != nil {
		t.Fatal(err)
	}
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": "1500.00", "currency": "USD"}},
	})
	errData := AsMap(AsMap(resp["error"])["data"])
	if stringField(errData, "approval_request_id") == "" {
		t.Fatalf("notifier failure blocked request creation: %v", resp)
	}
}

func TestApprovalWebhookURLConfigLoads(t *testing.T) {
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
	doc["approval_webhook_url"] = "https://hooks.example.test/services/T000/B000/XXX"
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	notifier, ok := wrapper.config.ApprovalNotifier.(*SlackWebhookNotifier)
	if !ok || notifier == nil {
		t.Fatalf("approval_webhook_url did not install SlackWebhookNotifier: %T", wrapper.config.ApprovalNotifier)
	}
	if notifier.URL != "https://hooks.example.test/services/T000/B000/XXX" {
		t.Fatalf("notifier URL = %q", notifier.URL)
	}
}
