package agentid

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestOIDCVerifierJWKSURLFetchAndRotation(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Value
	current.Store(rsaJWKS(t, &oldKey.PublicKey, "rsa-old"))
	var fetches atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		json.NewEncoder(w).Encode(current.Load())
	}))
	defer server.Close()
	verifier, err := NewOIDCVerifierWithJWKSURL("https://idp.example.com", "agentid-approvals", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	verifier.minRefetch = 0 // tests rotate back-to-back
	claims := baseClaims("https://idp.example.com", "agentid-approvals")
	if _, err := verifier.Verify(signRS256JWT(t, oldKey, "rsa-old", claims)); err != nil {
		t.Fatalf("initial token rejected: %v", err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d after first verify, want 1", got)
	}
	// Cached: a second verify with a known kid does not refetch.
	if _, err := verifier.Verify(signRS256JWT(t, oldKey, "rsa-old", claims)); err != nil {
		t.Fatal(err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d after cached verify, want 1", got)
	}
	// IdP rotates: unknown kid triggers exactly one refetch, then verifies.
	current.Store(rsaJWKS(t, &newKey.PublicKey, "rsa-new"))
	if _, err := verifier.Verify(signRS256JWT(t, newKey, "rsa-new", claims)); err != nil {
		t.Fatalf("rotated token rejected: %v", err)
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("fetches = %d after rotation, want 2", got)
	}
	// Old key is gone from the new JWKS: fails closed.
	if _, err := verifier.Verify(signRS256JWT(t, oldKey, "rsa-old", claims)); err == nil {
		t.Fatal("retired kid accepted after rotation")
	}
}

func TestOIDCVerifierJWKSURLFailureKeepsLastGood(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var healthy atomic.Bool
	healthy.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !healthy.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(rsaJWKS(t, &key.PublicKey, "rsa-1"))
	}))
	defer server.Close()
	verifier, err := NewOIDCVerifierWithJWKSURL("https://idp.example.com", "agentid-approvals", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	verifier.minRefetch = 0
	claims := baseClaims("https://idp.example.com", "agentid-approvals")
	if _, err := verifier.Verify(signRS256JWT(t, key, "rsa-1", claims)); err != nil {
		t.Fatal(err)
	}
	// Endpoint breaks, then an unknown kid arrives: the fetch error is
	// reported and the last-good keys stay in place (known kid still works).
	healthy.Store(false)
	if _, err := verifier.Verify(signRS256JWT(t, key, "rsa-unknown", claims)); err == nil {
		t.Fatal("unknown kid accepted while JWKS endpoint is down")
	}
	if _, err := verifier.Verify(signRS256JWT(t, key, "rsa-1", claims)); err != nil {
		t.Fatalf("last-good keys lost after failed refetch: %v", err)
	}
}

func TestOIDCJWKSURLConfigLoads(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(rsaJWKS(t, &key.PublicKey, "rsa-1"))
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
	load := func(extra map[string]any) error {
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		for k, v := range extra {
			doc[k] = v
		}
		patched, _ := json.Marshal(doc)
		if err := os.WriteFile(configPath, patched, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := LoadMCPWrapper(configPath)
		return err
	}
	base := map[string]any{
		"approval_oidc_issuer":   "https://idp.example.com",
		"approval_oidc_audience": "agentid-approvals",
	}
	withURL := map[string]any{"approval_oidc_jwks_url": server.URL}
	for k, v := range base {
		withURL[k] = v
	}
	if err := load(withURL); err != nil {
		t.Fatalf("JWKS URL config rejected: %v", err)
	}
	// File and URL are mutually exclusive.
	jwksFile := filepath.Join(dir, "jwks.json")
	if err := os.WriteFile(jwksFile, []byte(`{"keys":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	both := map[string]any{"approval_oidc_jwks_url": server.URL, "approval_oidc_jwks_file": jwksFile}
	for k, v := range base {
		both[k] = v
	}
	if err := load(both); err == nil {
		t.Fatal("jwks file + url loaded together")
	}
	// Non-loopback plaintext URL is refused.
	cleartext := map[string]any{"approval_oidc_jwks_url": "http://idp.example.com/jwks.json"}
	for k, v := range base {
		cleartext[k] = v
	}
	if err := load(cleartext); err == nil {
		t.Fatal("plaintext non-loopback JWKS URL loaded")
	}
}

func TestOIDCVerifierJWKSFailedFetchIsRateLimited(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var fetches atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	verifier, err := NewOIDCVerifierWithJWKSURL("https://idp.example.com", "agentid-approvals", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	verifier.minRefetch = time.Hour
	token := signRS256JWT(t, key, "rsa-unknown", baseClaims("https://idp.example.com", "agentid-approvals"))
	for i := 0; i < 3; i++ {
		if _, err := verifier.Verify(token); err == nil {
			t.Fatal("unknown kid accepted")
		}
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("failed fetches = %d, want 1 (attempts must be rate-limited, not just successes)", got)
	}
}

func TestOIDCVerifierJWKSRefusesRedirects(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwksTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(rsaJWKS(t, &key.PublicKey, "rsa-1"))
	}))
	defer jwksTarget.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, jwksTarget.URL, http.StatusFound)
	}))
	defer redirector.Close()
	verifier, err := NewOIDCVerifierWithJWKSURL("https://idp.example.com", "agentid-approvals", redirector.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(signRS256JWT(t, key, "rsa-1", baseClaims("https://idp.example.com", "agentid-approvals"))); err == nil {
		t.Fatal("JWKS fetch followed a redirect (could downgrade to plaintext)")
	}
}
