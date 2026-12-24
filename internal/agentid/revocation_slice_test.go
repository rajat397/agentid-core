package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// statusTokenFor builds one status list at an explicit monotonic version
// (P4-R04): the refresh sequence in TestStatusFileRefreshRevokesWithoutRestart
// is v1 (valid) then v2 (revoked), never an equal-version fork.
func statusTokenFor(t *testing.T, signer Signer, bits int, version uint64) string {
	t.Helper()
	now := int(time.Now().Unix())
	token, err := BuildStatusToken("https://example.invalid/status", []int{bits}, signer, now, now+600, 300, version)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func statusFileWrapper(t *testing.T, hits *int64) (*MCPWrapper, Signer, string) {
	t.Helper()
	t.Setenv("STATUS_TEST_TOKEN", "status-secret")
	signer, pub := newSigner(t, "mcp_status_signer")
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(hits, 1)
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)
	idx := 0
	delegation, err := CreateDelegation(nil,
		map[string]any{"type": "human", "id": "usr"}, "marketing-agent",
		map[string]any{"permissions": []any{map[string]any{
			"action": "ad.credit.purchase", "system": "meta-ads"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, StatusIdx: &idx})
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(t.TempDir(), "status.token")
	valid := statusTokenFor(t, signer, 0x00, 1)
	if err := os.WriteFile(tokenPath, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	config := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
			ResourceType: "ad_credit_account", ResourceIDField: "account",
			AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect, Provenance: ProvenanceTrusted,
			DownstreamURL: downstream.URL, DownstreamMethod: "POST", CredentialEnv: "STATUS_TEST_TOKEN",
		}},
		Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: pub, Signer: signer,
		Fleet: "marketing", StatusToken: valid, StatusKeys: signer.PublicKeys(),
		StatusFile: tokenPath,
	}
	wrapper, err := NewMCPWrapper(config)
	if err != nil {
		t.Fatal(err)
	}
	return wrapper, signer, tokenPath
}

func TestStatusFileRefreshRevokesWithoutRestart(t *testing.T) {
	var hits int64
	wrapper, signer, tokenPath := statusFileWrapper(t, &hits)
	call := func() map[string]any {
		return wrapper.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase_ad_credit",
				"arguments": map[string]any{"amount": 100, "currency": "USD", "account": "a"}},
		})
	}
	if resp := call(); AsMap(resp["error"]) != nil {
		t.Fatalf("valid status denied: %v", resp["error"])
	}
	if atomic.LoadInt64(&hits) != 1 {
		t.Fatalf("hits=%d want 1", hits)
	}
	writeToken := func(tok string, bump time.Duration) {
		t.Helper()
		if err := os.WriteFile(tokenPath, []byte(tok), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := time.Now().Add(bump)
		if err := os.Chtimes(tokenPath, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	writeToken(statusTokenFor(t, signer, 0x01, 2), 2*time.Second)
	if resp := call(); AsMap(resp["error"]) == nil {
		t.Fatalf("revoked status file not honored without restart: %v", resp)
	}
	if atomic.LoadInt64(&hits) != 1 {
		t.Fatalf("revoked call reached downstream: hits=%d", hits)
	}
	// Malformed refresh keeps last-good (revoked) state.
	writeToken("garbage-token", 4*time.Second)
	if resp := call(); AsMap(resp["error"]) == nil {
		t.Fatalf("malformed refresh replaced last-good revoked state: %v", resp)
	}
}

func TestStatusFileConfigLoads(t *testing.T) {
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
	statusPath := filepath.Join(dir, "status.token")
	if err := os.WriteFile(statusPath, []byte("placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc["status_file"] = statusPath
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.StatusFile != statusPath {
		t.Fatalf("config.StatusFile = %q, want %q", wrapper.config.StatusFile, statusPath)
	}
}
