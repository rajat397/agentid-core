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
	"time"
)

func TestLeaseBrokerIssueSecretRevokeExpiry(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	broker := NewLeaseBroker(func(env string) (string, error) {
		if env == "TOKEN_A" {
			return "secret-a", nil
		}
		return "", os.ErrNotExist
	})
	broker.now = func() time.Time { return now }

	lease, err := broker.Issue("meta-ads", "ad.credit.purchase", "TOKEN_A", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action})
	if err != nil || secret != "secret-a" {
		t.Fatalf("secret = %q, %v", secret, err)
	}
	// Unknown system secret fails closed at issue time.
	if _, err := broker.Issue("nope", "x", "TOKEN_MISSING", time.Minute); err == nil {
		t.Fatal("issue with unresolved secret succeeded")
	}
	// Expiry: move clock past TTL.
	now = now.Add(2 * time.Minute)
	if _, err := broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action}); err == nil {
		t.Fatal("expired lease still resolves a secret")
	}
	// Revoke: fresh lease, revoke, secret must not resolve.
	now = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	lease2, err := broker.Issue("meta-ads", "ad.credit.purchase", "TOKEN_A", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if revoked, _ := broker.Revoke(lease2.ID); !revoked {
		t.Fatal("Revoke returned false for live lease")
	}
	if _, err := broker.SecretForBinding(lease2.ID, lease2.Action, LeaseBinding{Kind: "legacy", Value: lease2.Action}); err == nil {
		t.Fatal("revoked lease still resolves a secret")
	}
	// RevokeSystem blocks new issues for that system only.
	_ = broker.RevokeSystem("meta-ads")
	if _, err := broker.Issue("meta-ads", "ad.credit.purchase", "TOKEN_A", time.Minute); err == nil {
		t.Fatal("issue after RevokeSystem succeeded")
	}
	other, err := broker.Issue("zendesk", "support.ticket.lookup", "TOKEN_A", time.Minute)
	if err != nil {
		t.Fatalf("other system blocked by RevokeSystem: %v", err)
	}
	if _, err := broker.SecretForBinding(other.ID, other.Action, LeaseBinding{Kind: "legacy", Value: other.Action}); err != nil {
		t.Fatalf("other system secret broken: %v", err)
	}
}

func brokerTestWrapper(t *testing.T, downstreamURL string) *MCPWrapper {
	t.Helper()
	t.Setenv("BROKER_TEST_TOKEN", "super-secret-value")
	wrapper := hookTestWrapper(t, false)
	// Replace tools with a downstream-backed mapping + broker.
	wrapper.config.Tools = []ToolMapping{{
		Name: "purchase", Action: "ad.credit.purchase", System: "meta-ads",
		ResourceType: "ad_credit_account", ResourceIDField: "account",
		AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect, Provenance: ProvenanceTrusted,
		CredentialEnv: "BROKER_TEST_TOKEN", DownstreamURL: downstreamURL, DownstreamMethod: "POST",
	}}
	wrapper.config.Broker = NewLeaseBroker(envSecretProvider)
	// hookTestWrapper's profile disables approval-for-side-effect; keep.
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	return rebuilt
}

func TestBrokerWrapperUsesLeaseAndNeverLeaksSecret(t *testing.T) {
	var gotAuth string
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		w.Write([]byte(`{"echo":` + string(body) + `}`))
	}))
	defer downstream.Close()
	wrapper := brokerTestWrapper(t, downstream.URL)
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("brokered call denied: %v", resp["error"])
	}
	if gotAuth != "Bearer super-secret-value" {
		t.Fatalf("downstream Authorization = %q, want real secret via broker", gotAuth)
	}
	encoded, _ := json.Marshal(resp)
	if strings.Contains(string(encoded), "super-secret-value") {
		t.Fatalf("secret leaked into agent-visible response: %s", encoded)
	}
	if len(wrapper.config.Broker.Leases()) == 0 {
		t.Fatal("broker recorded no leases")
	}
	// RevokeSystem → next call fails closed on credential resolution.
	_ = wrapper.config.Broker.RevokeSystem("meta-ads")
	resp = wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("call after RevokeSystem not denied: %v", resp)
	}
}

func TestBrokerConfigFlagLoads(t *testing.T) {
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
	doc["broker"] = true
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.Broker == nil {
		t.Fatal("broker:true in config did not install a LeaseBroker")
	}
}
