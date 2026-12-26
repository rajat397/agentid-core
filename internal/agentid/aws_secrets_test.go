package agentid

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAWSSecretsManagerProviderResolves(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_REGION", "eu-west-1")
	var gotTarget, gotAuth, gotDate string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTarget = r.Header.Get("X-Amz-Target")
		gotAuth = r.Header.Get("Authorization")
		gotDate = r.Header.Get("X-Amz-Date")
		gotBody, _ = io.ReadAll(r.Body)
		json.NewEncoder(w).Encode(map[string]any{"SecretString": "aws-secret-value"})
	}))
	defer server.Close()
	provider := AWSSecretsManagerProvider{Endpoint: server.URL}
	got, err := provider.Resolve("MY_TOKEN")
	if err != nil || got != "aws-secret-value" {
		t.Fatalf("resolve = %q, %v", got, err)
	}
	if gotTarget != "secretsmanager.GetSecretValue" {
		t.Fatalf("target=%q", gotTarget)
	}
	var reqBody map[string]any
	if err := json.Unmarshal(gotBody, &reqBody); err != nil {
		t.Fatal(err)
	}
	if reqBody["SecretId"] != "MY_TOKEN" {
		t.Fatalf("SecretId=%v", reqBody["SecretId"])
	}
	// Independently recompute the SigV4 signature.
	host := strings.TrimPrefix(server.URL, "http://")
	host = strings.TrimPrefix(host, "https://")
	payloadHash := sha256.Sum256(gotBody)
	payloadHex := hex.EncodeToString(payloadHash[:])
	canonicalHeaders := "host:" + host + "\n" +
		"x-amz-date:" + gotDate + "\n" +
		"x-amz-target:secretsmanager.GetSecretValue\n"
	canonicalRequest := "POST\n/\n\n" + canonicalHeaders + "\nhost;x-amz-date;x-amz-target\n" + payloadHex
	scope := gotDate[:8] + "/eu-west-1/secretsmanager/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + gotDate + "\n" + scope + "\n" + sha256Hex([]byte(canonicalRequest))
	wantSig := sigV4HexService("test-secret-key", gotDate[:8], "eu-west-1", "secretsmanager", stringToSign)
	if !strings.Contains(gotAuth, "Signature="+wantSig) {
		t.Fatalf("Authorization %q does not contain recomputed signature %s", gotAuth, wantSig)
	}
	if !strings.Contains(gotAuth, "Credential=AKIDEXAMPLE/"+gotDate[:8]+"/eu-west-1/secretsmanager/aws4_request") {
		t.Fatalf("credential scope wrong: %q", gotAuth)
	}
}

func TestAWSSecretsManagerProviderErrors(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	provider := AWSSecretsManagerProvider{Endpoint: "http://127.0.0.1:1"}
	if _, err := provider.Resolve("MY_TOKEN"); err == nil {
		t.Fatal("missing AWS credentials resolved")
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()
	provider.Endpoint = server.URL
	if _, err := provider.Resolve("MY_TOKEN"); err == nil {
		t.Fatal("HTTP 400 resolved")
	}
}

func TestAWSSecretsManagerBrokerSourceLoads(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"SecretString": "cfg-aws-secret"})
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
	doc["broker_secret_source"] = "awssecrets"
	doc["broker_secret_aws_endpoint"] = server.URL
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.Broker == nil {
		t.Fatal("awssecrets broker not installed")
	}
	lease, err := wrapper.config.Broker.Issue("meta-ads", "ad.credit.purchase", "TRYIT_DOWNSTREAM_TOKEN", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := wrapper.config.Broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action})
	if err != nil || secret != "cfg-aws-secret" {
		t.Fatalf("config aws secret = %q, %v", secret, err)
	}
}

func sigV4HexService(secret, date, region, service, stringToSign string) string {
	hmacSHA256 := func(key, data []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write(data)
		return m.Sum(nil)
	}
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	return hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))
}

func TestAWSSecretsManagerSessionTokenSigned(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("AWS_SESSION_TOKEN", "tok-session-123")
	var gotAuth, gotDate, gotToken string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotDate = r.Header.Get("X-Amz-Date")
		gotToken = r.Header.Get("X-Amz-Security-Token")
		gotBody, _ = io.ReadAll(r.Body)
		json.NewEncoder(w).Encode(map[string]any{"SecretString": "aws-secret-value"})
	}))
	defer server.Close()
	provider := AWSSecretsManagerProvider{Endpoint: server.URL}
	got, err := provider.Resolve("MY_TOKEN")
	if err != nil || got != "aws-secret-value" {
		t.Fatalf("resolve = %q, %v", got, err)
	}
	if gotToken != "tok-session-123" {
		t.Fatalf("security token header = %q", gotToken)
	}
	host := strings.TrimPrefix(server.URL, "http://")
	host = strings.TrimPrefix(host, "https://")
	payloadHash := sha256.Sum256(gotBody)
	payloadHex := hex.EncodeToString(payloadHash[:])
	canonicalHeaders := "host:" + host + "\n" +
		"x-amz-date:" + gotDate + "\n" +
		"x-amz-security-token:tok-session-123\n" +
		"x-amz-target:secretsmanager.GetSecretValue\n"
	canonicalRequest := "POST\n/\n\n" + canonicalHeaders + "\nhost;x-amz-date;x-amz-security-token;x-amz-target\n" + payloadHex
	scope := gotDate[:8] + "/eu-west-1/secretsmanager/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + gotDate + "\n" + scope + "\n" + sha256Hex([]byte(canonicalRequest))
	wantSig := sigV4HexService("test-secret-key", gotDate[:8], "eu-west-1", "secretsmanager", stringToSign)
	if !strings.Contains(gotAuth, "Signature="+wantSig) {
		t.Fatalf("Authorization %q does not contain session-token signature %s", gotAuth, wantSig)
	}
	if !strings.Contains(gotAuth, "SignedHeaders=host;x-amz-date;x-amz-security-token;x-amz-target") {
		t.Fatalf("signed headers missing security token: %q", gotAuth)
	}
}

func TestAWSSecretsManagerSecretBinaryResolves(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_SESSION_TOKEN", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"SecretBinary": base64.StdEncoding.EncodeToString([]byte("binary-secret-value")),
		})
	}))
	defer server.Close()
	provider := AWSSecretsManagerProvider{Endpoint: server.URL}
	got, err := provider.Resolve("MY_TOKEN")
	if err != nil || got != "binary-secret-value" {
		t.Fatalf("binary resolve = %q, %v", got, err)
	}
}

func TestBrokerChainComposesVaultAndAWS(t *testing.T) {
	t.Setenv("TRYIT_DOWNSTREAM_TOKEN", "")
	loadChain := func(extra map[string]any) (*MCPWrapper, error) {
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
		doc["broker_secret_source"] = "chain"
		for k, v := range extra {
			doc[k] = v
		}
		patched, _ := json.Marshal(doc)
		if err := os.WriteFile(configPath, patched, 0o644); err != nil {
			t.Fatal(err)
		}
		return LoadMCPWrapper(configPath)
	}
	resolveVia := func(t *testing.T, wrapper *MCPWrapper) string {
		t.Helper()
		lease, err := wrapper.config.Broker.Issue("meta-ads", "ad.credit.purchase", "TRYIT_DOWNSTREAM_TOKEN", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := wrapper.config.Broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action})
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	// AWS composition: endpoint configured, env secret unset.
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	awsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"SecretString": "chain-aws-secret"})
	}))
	defer awsServer.Close()
	wrapper, err := loadChain(map[string]any{"broker_secret_aws_endpoint": awsServer.URL})
	if err != nil {
		t.Fatal(err)
	}
	if got := resolveVia(t, wrapper); got != "chain-aws-secret" {
		t.Fatalf("chain aws secret = %q", got)
	}
	// Vault composition: addr configured, env secret unset.
	t.Setenv("VAULT_TOKEN", "vault-token")
	vaultServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"value": "chain-vault-secret"}},
		})
	}))
	defer vaultServer.Close()
	wrapper, err = loadChain(map[string]any{"broker_secret_vault_addr": vaultServer.URL})
	if err != nil {
		t.Fatal(err)
	}
	if got := resolveVia(t, wrapper); got != "chain-vault-secret" {
		t.Fatalf("chain vault secret = %q", got)
	}
	// Chain with no extras configured must still refuse at load.
	if _, err := loadChain(map[string]any{}); err == nil {
		t.Fatal("chain with no extras loaded")
	}
}
