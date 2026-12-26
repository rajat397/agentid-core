package agentid

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestVaultSecretProviderResolvesKVv2(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "vault-token-123")
	var gotPath, gotToken string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Vault-Token")
		if r.URL.Path == "/v1/secret/agentid/my_token" {
			json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"data": map[string]any{"value": "vault-secret"}},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	provider := VaultSecretProvider(VaultOptions{Addr: server.URL, Prefix: "secret/agentid"})
	got, err := provider("MY_TOKEN")
	if err != nil || got != "vault-secret" {
		t.Fatalf("vault resolve = %q, %v", got, err)
	}
	if gotPath != "/v1/secret/agentid/my_token" {
		t.Fatalf("path=%q", gotPath)
	}
	if gotToken != "vault-token-123" {
		t.Fatalf("token header=%q", gotToken)
	}
	if _, err := provider("MISSING_TOKEN"); err == nil {
		t.Fatal("404 from vault resolved as secret")
	}
	if _, err := provider("BAD/NAME"); err == nil {
		t.Fatal("invalid env name accepted")
	}
}

func TestVaultSecretProviderErrors(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "tok")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/secret/agentid/denied_token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"other": "x"}},
		})
	}))
	defer server.Close()
	provider := VaultSecretProvider(VaultOptions{Addr: server.URL, Prefix: "secret/agentid"})
	if _, err := provider("DENIED_TOKEN"); err == nil {
		t.Fatal("403 resolved")
	}
	if _, err := provider("OTHER_TOKEN"); err == nil {
		t.Fatal("missing field resolved")
	}
	// No token env → fail closed before any request succeeds.
	os.Unsetenv("VAULT_TOKEN")
	if _, err := provider("ANY_TOKEN"); err == nil {
		t.Fatal("resolved without VAULT_TOKEN")
	}
}

func TestVaultBrokerSourceConfigLoads(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "vault-token-123")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"value": "cfg-vault-secret"}},
		})
	}))
	defer server.Close()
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
	doc["broker_secret_source"] = "vault"
	doc["broker_secret_vault_addr"] = server.URL
	doc["broker_secret_vault_prefix"] = "secret/agentid"
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.Broker == nil {
		t.Fatal("vault broker not installed")
	}
	lease, err := wrapper.config.Broker.Issue("meta-ads", "ad.credit.purchase", "TRYIT_DOWNSTREAM_TOKEN", 60*1000000000)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := wrapper.config.Broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action})
	if err != nil || secret != "cfg-vault-secret" {
		t.Fatalf("vault secret via config = %q, %v", secret, err)
	}
}
