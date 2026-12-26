package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSessionLeaseScopeAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	broker := NewLeaseBroker(func(env string) (string, error) { return "s3cr3t", nil })
	broker.now = func() time.Time { return now }
	lease, err := broker.IssueSession("meta-ads", []string{"ad.credit.purchase", "ad.credit.refund"}, "TOKEN", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := broker.SecretFor(lease.ID, "ad.credit.refund"); err != nil || got != "s3cr3t" {
		t.Fatalf("scoped secret = %q, %v", got, err)
	}
	if _, err := broker.SecretFor(lease.ID, "ad.credit.delete"); err == nil {
		t.Fatal("out-of-scope action resolved a secret")
	}
	now = now.Add(2 * time.Minute)
	if _, err := broker.SecretFor(lease.ID, "ad.credit.purchase"); err == nil {
		t.Fatal("expired session lease resolved")
	}
	if _, err := broker.IssueSession("meta-ads", nil, "TOKEN", time.Minute); err == nil {
		t.Fatal("session lease with no actions issued")
	}
}

func TestWrapperSessionLeaseReusedAcrossCalls(t *testing.T) {
	resolutions := 0
	provider := func(env string) (string, error) {
		resolutions++
		return "session-secret", nil
	}
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	w := hookTestWrapper(t, false)
	w.config.Tools[0].DownstreamURL = downstream.URL
	w.config.Tools[0].DownstreamMethod = "POST"
	w.config.Tools[0].CredentialEnv = "SESSION_TOKEN"
	w.config.Tools[0].SessionScoped = true
	w.config.SessionScope = "session" // P9: session-scoped tools require a declared session scope
	w.config.Broker = NewLeaseBroker(provider)
	wrapper, err := NewMCPWrapper(w.config)
	if err != nil {
		t.Fatal(err)
	}
	call := func() {
		t.Helper()
		resp := wrapper.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 100, "currency": "USD"}},
		})
		if AsMap(resp["error"]) != nil {
			t.Fatalf("session-scoped call denied: %v", resp["error"])
		}
	}
	call()
	call()
	if resolutions != 1 {
		t.Fatalf("provider resolutions=%d want 1 (session lease reused)", resolutions)
	}
	// Revoke the session lease → next call issues a fresh one.
	for _, l := range wrapper.config.Broker.Leases() {
		if len(l.Actions) > 0 {
			wrapper.config.Broker.Revoke(l.ID)
		}
	}
	call()
	if resolutions != 2 {
		t.Fatalf("provider resolutions after revoke=%d want 2 (reissued)", resolutions)
	}
}

func TestSessionScopedConfigLoads(t *testing.T) {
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
	tools := doc["tools"].([]any)
	tools[0].(map[string]any)["session_scoped"] = true
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !wrapper.config.Tools[0].SessionScoped {
		t.Fatal("session_scoped did not load")
	}
}
