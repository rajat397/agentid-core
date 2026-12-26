package agentid

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGCPSecretManagerProviderResolves(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "agentid-test")
	t.Setenv("GOOGLE_ACCESS_TOKEN", "ya29.test-token")
	var gotAuth, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		json.NewEncoder(w).Encode(map[string]any{
			"name": "projects/agentid-test/secrets/my_token/versions/3",
			"payload": map[string]any{
				"data": base64.StdEncoding.EncodeToString([]byte("gcp-secret-value")),
			},
		})
	}))
	defer server.Close()
	provider := GCPSecretManagerProvider{Endpoint: server.URL}
	got, err := provider.Resolve("MY_TOKEN")
	if err != nil || got != "gcp-secret-value" {
		t.Fatalf("resolve = %q, %v", got, err)
	}
	if gotAuth != "Bearer ya29.test-token" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	wantPath := "/v1/projects/agentid-test/secrets/my_token/versions/latest:access"
	if gotPath != wantPath {
		t.Fatalf("path = %q want %q", gotPath, wantPath)
	}
}

func TestGCPSecretManagerProviderErrors(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")
	t.Setenv("GOOGLE_ACCESS_TOKEN", "ya29.test-token")
	provider := GCPSecretManagerProvider{Endpoint: "http://127.0.0.1:1"}
	if _, err := provider.Resolve("MY_TOKEN"); err == nil || !strings.Contains(err.Error(), "GOOGLE_CLOUD_PROJECT") {
		t.Fatalf("missing project err = %v", err)
	}
	t.Setenv("GOOGLE_CLOUD_PROJECT", "agentid-test")
	t.Setenv("GOOGLE_ACCESS_TOKEN", "")
	if _, err := provider.Resolve("MY_TOKEN"); err == nil || !strings.Contains(err.Error(), "GOOGLE_ACCESS_TOKEN") {
		t.Fatalf("missing token err = %v", err)
	}
	t.Setenv("GOOGLE_ACCESS_TOKEN", "ya29.test-token")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "denied")
	}))
	defer server.Close()
	provider.Endpoint = server.URL
	if _, err := provider.Resolve("MY_TOKEN"); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("403 err = %v", err)
	}
	server2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"payload": map[string]any{"data": "!!!not-base64!!!"}})
	}))
	defer server2.Close()
	provider.Endpoint = server2.URL
	if _, err := provider.Resolve("MY_TOKEN"); err == nil {
		t.Fatal("invalid base64 payload resolved")
	}
}

func TestGCPSecretManagerBrokerSourceLoads(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "agentid-test")
	t.Setenv("GOOGLE_ACCESS_TOKEN", "ya29.test-token")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"payload": map[string]any{"data": base64.StdEncoding.EncodeToString([]byte("cfg-gcp-secret"))},
		})
	}))
	defer server.Close()
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := dir + "/mcp.json"
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["broker"] = true
	doc["broker_secret_source"] = "gcpsecrets"
	doc["broker_secret_gcp_endpoint"] = server.URL
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.Broker == nil {
		t.Fatal("gcpsecrets broker not installed")
	}
	lease, err := wrapper.config.Broker.Issue("meta-ads", "ad.credit.purchase", "TRYIT_DOWNSTREAM_TOKEN", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := wrapper.config.Broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action})
	if err != nil || secret != "cfg-gcp-secret" {
		t.Fatalf("config gcp secret = %q, %v", secret, err)
	}
}
