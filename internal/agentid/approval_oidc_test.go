package agentid

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func b64urlRaw(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func rsaJWKS(t *testing.T, key *rsa.PublicKey, kid string) map[string]any {
	t.Helper()
	return map[string]any{"keys": []any{map[string]any{
		"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
		"n": b64urlRaw(key.N.Bytes()), "e": b64urlRaw(big.NewInt(int64(key.E)).Bytes()),
	}}}
}

func ecJWKS(t *testing.T, key *ecdsa.PublicKey, kid string) map[string]any {
	t.Helper()
	pad := func(v *big.Int) string {
		out := make([]byte, 32)
		v.FillBytes(out)
		return b64urlRaw(out)
	}
	return map[string]any{"keys": []any{map[string]any{
		"kty": "EC", "kid": kid, "alg": "ES256", "crv": "P-256",
		"x": pad(key.X), "y": pad(key.Y),
	}}}
}

func signRS256JWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := b64urlRaw([]byte(fmt.Sprintf(`{"alg":"RS256","typ":"JWT","kid":%q}`, kid)))
	payload, _ := json.Marshal(claims)
	signingInput := header + "." + b64urlRaw(payload)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + b64urlRaw(sig)
}

func signES256JWT(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := b64urlRaw([]byte(fmt.Sprintf(`{"alg":"ES256","typ":"JWT","kid":%q}`, kid)))
	payload, _ := json.Marshal(claims)
	signingInput := header + "." + b64urlRaw(payload)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + b64urlRaw(sig)
}

func baseClaims(issuer, audience string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss": issuer, "aud": audience, "sub": "operator@acme",
		"iat": now, "nbf": now - 5, "exp": now + 300,
	}
}

func TestOIDCVerifierRS256AndES256(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := []any{}
	for _, set := range []map[string]any{rsaJWKS(t, &rsaKey.PublicKey, "rsa-1"), ecJWKS(t, &ecKey.PublicKey, "ec-1")} {
		keys = append(keys, set["keys"].([]any)...)
	}
	jwks := map[string]any{"keys": keys}
	verifier, err := NewOIDCVerifier("https://idp.example.com", "agentid-approvals", jwks)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := verifier.Verify(signRS256JWT(t, rsaKey, "rsa-1", baseClaims("https://idp.example.com", "agentid-approvals")))
	if err != nil {
		t.Fatal(err)
	}
	if stringField(claims, "sub") != "operator@acme" {
		t.Fatalf("claims = %v", claims)
	}
	if _, err := verifier.Verify(signES256JWT(t, ecKey, "ec-1", baseClaims("https://idp.example.com", "agentid-approvals"))); err != nil {
		t.Fatalf("ES256 rejected: %v", err)
	}
	// aud as a list is accepted.
	listClaims := baseClaims("https://idp.example.com", "agentid-approvals")
	listClaims["aud"] = []any{"other", "agentid-approvals"}
	if _, err := verifier.Verify(signRS256JWT(t, rsaKey, "rsa-1", listClaims)); err != nil {
		t.Fatalf("aud list rejected: %v", err)
	}
}

func TestOIDCVerifierRejects(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := rsaJWKS(t, &rsaKey.PublicKey, "rsa-1")
	verifier, err := NewOIDCVerifier("https://idp.example.com", "agentid-approvals", jwks)
	if err != nil {
		t.Fatal(err)
	}
	valid := func() map[string]any { return baseClaims("https://idp.example.com", "agentid-approvals") }
	cases := map[string]string{
		"wrong audience": func() string { c := valid(); c["aud"] = "someone-else"; return signRS256JWT(t, rsaKey, "rsa-1", c) }(),
		"wrong issuer": func() string {
			c := valid()
			c["iss"] = "https://evil.example.com"
			return signRS256JWT(t, rsaKey, "rsa-1", c)
		}(),
		"expired": func() string {
			c := valid()
			c["exp"] = time.Now().Add(-time.Minute).Unix()
			return signRS256JWT(t, rsaKey, "rsa-1", c)
		}(),
		"not yet valid": func() string {
			c := valid()
			c["nbf"] = time.Now().Add(time.Hour).Unix()
			return signRS256JWT(t, rsaKey, "rsa-1", c)
		}(),
		"unknown kid":         signRS256JWT(t, rsaKey, "rsa-other", valid()),
		"alg none":            b64urlRaw([]byte(`{"alg":"none","kid":"rsa-1"}`)) + "." + b64urlRaw([]byte(`{"iss":"https://idp.example.com","aud":"agentid-approvals","sub":"x","exp":9999999999}`)) + ".",
		"alg HS256 confusion": b64urlRaw([]byte(`{"alg":"HS256","kid":"rsa-1"}`)) + "." + b64urlRaw([]byte(`{"iss":"https://idp.example.com","aud":"agentid-approvals","sub":"x","exp":9999999999}`)) + "." + b64urlRaw([]byte("hmac-signature")),
		"tampered": func() string {
			token := signRS256JWT(t, rsaKey, "rsa-1", valid())
			parts := strings.Split(token, ".")
			payload, _ := json.Marshal(map[string]any{"iss": "https://idp.example.com", "aud": "agentid-approvals", "sub": "mallory", "exp": 9999999999})
			return parts[0] + "." + b64urlRaw(payload) + "." + parts[2]
		}(),
		"garbage": "not-a-jwt",
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := verifier.Verify(token); err == nil {
				t.Fatalf("token %q accepted", name)
			}
		})
	}
}

func TestOIDCConfigLoads(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	jwksPath := filepath.Join(dir, "jwks.json")
	// Real JWKS shape from the IdP (certificate-less public keys).
	jwksData, _ := json.Marshal(rsaJWKS(t, &rsaKey.PublicKey, "rsa-1"))
	if err := os.WriteFile(jwksPath, jwksData, 0o644); err != nil {
		t.Fatal(err)
	}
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
	if err := load(map[string]any{
		"approval_oidc_issuer":    "https://idp.example.com",
		"approval_oidc_audience":  "agentid-approvals",
		"approval_oidc_jwks_file": jwksPath,
	}); err != nil {
		t.Fatalf("OIDC config rejected: %v", err)
	}
	// All three are required together.
	if err := load(map[string]any{"approval_oidc_issuer": "https://idp.example.com"}); err == nil {
		t.Fatal("partial OIDC config loaded")
	}
}

func TestApprovalHTTPOIDCBearer(t *testing.T) {
	t.Setenv("APPROVAL_HTTP_TOKEN", "approval-secret")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := NewOIDCVerifier("https://idp.example.com", "agentid-approvals", rsaJWKS(t, &rsaKey.PublicKey, "rsa-1"))
	if err != nil {
		t.Fatal(err)
	}
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := approvalHTTPWrapper(t, downstream.URL, durableReviewer(t))
	wrapper.config.ApprovalOIDC = jwks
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
	review := func(token string) int {
		body := `{"decision":"approve"}`
		req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/approvals/"+reqID+"/review", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		httpResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer httpResp.Body.Close()
		return httpResp.StatusCode
	}
	if code := review(signRS256JWT(t, rsaKey, "rsa-1", baseClaims("https://idp.example.com", "agentid-approvals"))); code != http.StatusOK {
		t.Fatalf("OIDC-authenticated review status = %d", code)
	}
	got, err := wrapper.config.ApprovalWorkflow.Get(reqID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Notes, "operator@acme") {
		t.Fatalf("verified OIDC subject not recorded in notes: %q", got.Notes)
	}
	// P5-R06: the verified OIDC assertion is a signed field of the approval.
	assertion := AsMap(got.Approval["approver_assertion"])
	if assertion["source"] != "oidc" || assertion["issuer"] != "https://idp.example.com" ||
		assertion["subject"] != "operator@acme" {
		t.Fatalf("approver assertion not recorded in approval: %v", got.Approval["approver_assertion"])
	}
	if err := VerifyApprovalSignature(got.Approval); err != nil {
		t.Fatalf("signed approval with OIDC assertion does not verify: %v", err)
	}
	// Tampering with the assertion invalidates the signed approval.
	assertion["subject"] = "someone-else"
	if err := VerifyApprovalSignature(got.Approval); err == nil {
		t.Fatal("tampered OIDC assertion still verified")
	}
}

func TestApprovalHTTPOIDCRejectsBadToken(t *testing.T) {
	t.Setenv("APPROVAL_HTTP_TOKEN", "approval-secret")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewOIDCVerifier("https://idp.example.com", "agentid-approvals", rsaJWKS(t, &rsaKey.PublicKey, "rsa-1"))
	if err != nil {
		t.Fatal(err)
	}
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := approvalHTTPWrapper(t, downstream.URL, durableReviewer(t))
	wrapper.config.ApprovalOIDC = verifier
	server := httptest.NewServer(approvalMux(wrapper))
	defer server.Close()
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 1500, "currency": "USD"}},
	})
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	// Signed by the wrong key → 401 and the request stays pending.
	forged := signRS256JWT(t, otherKey, "rsa-1", baseClaims("https://idp.example.com", "agentid-approvals"))
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/approvals/"+reqID+"/review", strings.NewReader(`{"decision":"approve"}`))
	req.Header.Set("Authorization", "Bearer "+forged)
	httpResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("forged token status = %d want 401", httpResp.StatusCode)
	}
	got, err := wrapper.config.ApprovalWorkflow.Get(reqID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "pending" {
		t.Fatalf("forged token mutated the request: %q", got.Status)
	}
}

func TestOIDCVerifierAZPAndOffCurve(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewOIDCVerifier("https://idp.example.com", "agentid-approvals", rsaJWKS(t, &rsaKey.PublicKey, "rsa-1"))
	if err != nil {
		t.Fatal(err)
	}
	claims := baseClaims("https://idp.example.com", "agentid-approvals")
	claims["aud"] = []any{"other", "agentid-approvals"}
	claims["azp"] = "some-other-client"
	if _, err := verifier.Verify(signRS256JWT(t, rsaKey, "rsa-1", claims)); err == nil {
		t.Fatal("azp mismatch accepted for a multi-audience token")
	}
	claims["azp"] = "agentid-approvals"
	if _, err := verifier.Verify(signRS256JWT(t, rsaKey, "rsa-1", claims)); err != nil {
		t.Fatalf("matching azp rejected: %v", err)
	}
	// Off-curve EC point is refused at JWKS parse time.
	badJWKS := map[string]any{"keys": []any{map[string]any{
		"kty": "EC", "kid": "ec-bad", "alg": "ES256", "crv": "P-256",
		"x": b64urlRaw(big.NewInt(1).Bytes()), "y": b64urlRaw(big.NewInt(1).Bytes()),
	}}}
	if _, err := NewOIDCVerifier("https://idp.example.com", "agentid-approvals", badJWKS); err == nil {
		t.Fatal("off-curve EC key accepted")
	}
}
