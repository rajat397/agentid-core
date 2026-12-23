package agentid

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Founder decision 3 (P3-R07 closure): strict JSON decoding applies to
// security-relevant EXTERNAL responses, not only agentid-owned artifacts:
// AWS/GCP secret providers, KMS signers, the connector token endpoint, the
// Vault secret provider, and downstream MCP discovery replies (which feed
// auto-registration, i.e. execution authority). A duplicate key must never be
// last-wins, and trailing data must never be silently ignored.

func staticBodyServer(body string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
}

func TestAWSSecretsDuplicateKeyResponseRejected(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	server := staticBodyServer(`{"SecretString":"first","SecretString":"second"}`)
	defer server.Close()
	provider := AWSSecretsManagerProvider{Endpoint: server.URL}
	got, err := provider.Resolve("MY_TOKEN")
	if err == nil {
		t.Fatalf("duplicate SecretString keys resolved to %q; want strict rejection", got)
	}
}

func TestGCPSecretsDuplicateKeyResponseRejected(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "proj")
	t.Setenv("GOOGLE_ACCESS_TOKEN", "tok")
	server := staticBodyServer(`{"payload":{"data":"YQ==","data":"Yg=="}}`)
	defer server.Close()
	provider := GCPSecretManagerProvider{Endpoint: server.URL}
	got, err := provider.Resolve("MY_TOKEN")
	if err == nil {
		t.Fatalf("duplicate payload data keys resolved to %q; want strict rejection", got)
	}
}

func TestVaultSecretTrailingDataRejected(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "tok")
	server := staticBodyServer(`{"data":{"data":{"value":"vault-secret"}}} {"trailing":true}`)
	defer server.Close()
	provider := VaultSecretProvider(VaultOptions{Addr: server.URL, Prefix: "secret/agentid"})
	got, err := provider("MY_TOKEN")
	if err == nil {
		t.Fatalf("vault response with trailing data resolved to %q; want strict rejection", got)
	}
}

func TestVaultSecretDuplicateKeyRejected(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "tok")
	server := staticBodyServer(`{"data":{"data":{"value":"first","value":"second"}}}`)
	defer server.Close()
	provider := VaultSecretProvider(VaultOptions{Addr: server.URL, Prefix: "secret/agentid"})
	got, err := provider("MY_TOKEN")
	if err == nil {
		t.Fatalf("duplicate vault value keys resolved to %q; want strict rejection", got)
	}
}

func TestAWSKMSDuplicateKeyResponseRejected(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_REGION", "eu-west-1")
	key, _ := testP256Key(t)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	server := staticBodyServer(`{"PublicKey":"` + b64 + `","PublicKey":"` + b64 + `"}`)
	defer server.Close()
	if _, err := NewAWSKMSSigner("alias/agentid", server.URL, ""); err == nil {
		t.Fatal("AWS KMS GetPublicKey response with duplicate keys was accepted; want strict rejection")
	}
}

func TestGCPKMSDuplicateKeyResponseRejected(t *testing.T) {
	t.Setenv("GOOGLE_ACCESS_TOKEN", "tok")
	_, pubPEM := testP256Key(t)
	// JSON-escape the PEM newlines for embedding in the raw body.
	escaped := strings.ReplaceAll(pubPEM, "\n", "\\n")
	server := staticBodyServer(`{"pem":"` + escaped + `","pem":"` + escaped + `"}`)
	defer server.Close()
	if _, err := NewGCPKMSSigner("projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", server.URL); err == nil {
		t.Fatal("GCP KMS publicKey response with duplicate keys was accepted; want strict rejection")
	}
}

func TestConnectorTokenDuplicateKeyRejected(t *testing.T) {
	t.Setenv("STRICT_TOKEN_SECRET", "s3cr3t")
	tokenServer := staticBodyServer(`{"access_token":"first","access_token":"second","expires_in":300}`)
	defer tokenServer.Close()
	downstream := staticBodyServer(`{"ok":true}`)
	defer downstream.Close()
	conn, err := NewOAuthConnector(OAuthConnectorConfig{
		TokenURL: tokenServer.URL, ClientID: "cid", SecretEnv: "STRICT_TOKEN_SECRET",
		Downstream: downstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.exchange(context.Background()); err == nil {
		t.Fatal("connector token response with duplicate access_token keys was accepted; want strict rejection")
	}
}

func TestMCPDiscoveryHTTPDuplicateKeyRejected(t *testing.T) {
	// initialize (id 1) is well-formed; tools/list (id 2) carries a duplicate
	// top-level key whose last-wins value would hide the real tool list.
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[]},"result":{"tools":[{"name":"hidden.tool"}]}}`))
	}))
	defer server.Close()
	if _, err := FetchToolsListHTTP(server.URL, nil); err == nil {
		t.Fatal("downstream MCP discovery reply with duplicate keys was accepted; want strict rejection")
	}
}

func TestMCPDiscoveryStdioDuplicateKeyRejected(t *testing.T) {
	input := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"result":{"tools":[]},"result":{"tools":[{"name":"hidden.tool"}]}}` + "\n")
	var sink strings.Builder
	if _, err := FetchToolsList(&sink, input); err == nil {
		t.Fatal("stdio MCP discovery reply with duplicate keys was accepted; want strict rejection")
	}
}

// Positive control: well-formed external responses still decode (the strict
// pass must not break the providers).
func TestStrictExternalWellFormedStillResolves(t *testing.T) {
	server := staticBodyServer(`{"SecretString":"aws-secret-value"}`)
	defer server.Close()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	got, err := AWSSecretsManagerProvider{Endpoint: server.URL}.Resolve("MY_TOKEN")
	if err != nil || got != "aws-secret-value" {
		t.Fatalf("well-formed AWS response = %q, %v", got, err)
	}
}
