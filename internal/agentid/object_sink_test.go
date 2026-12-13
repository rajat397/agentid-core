package agentid

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type objectCapture struct {
	mu     sync.Mutex
	puts   []string
	auths  []string
	bodies []string
	status int
}

func (c *objectCapture) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.puts = append(c.puts, r.Method+" "+r.URL.Path)
		c.auths = append(c.auths, r.Header.Get("Authorization"))
		c.bodies = append(c.bodies, string(body))
		c.mu.Unlock()
		if c.status != 0 {
			w.WriteHeader(c.status)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

func objectSinkWrapper(t *testing.T, downstreamURL, sinkDir string, configure func(*Ledger)) *MCPWrapper {
	t.Helper()
	t.Setenv("OBJECT_TEST_TOKEN", "object-secret")
	wrapper := sinkTestWrapper(t, downstreamURL, sinkDir)
	configure(wrapper.config.Ledger)
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	return rebuilt
}

func TestObjectSinkPutsReceipts(t *testing.T) {
	capture := &objectCapture{}
	objectServer := httptest.NewServer(capture.handler())
	defer objectServer.Close()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := objectSinkWrapper(t, downstream.URL, t.TempDir(), func(l *Ledger) {
		l.ObjectSinkURL = objectServer.URL
		l.ObjectSinkToken = "object-secret"
	})
	resp := sinkCall(t, wrapper)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("call denied: %v", resp["error"])
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(capture.puts) == 0 {
		t.Fatal("object sink received no PUTs")
	}
	found := false
	for i, p := range capture.puts {
		if strings.HasPrefix(p, "PUT /") && strings.Contains(capture.bodies[i], `"action":"ad.credit.purchase"`) {
			found = true
		}
		if capture.auths[i] != "Bearer object-secret" {
			t.Fatalf("PUT auth = %q", capture.auths[i])
		}
		if strings.Contains(capture.bodies[i], "object-secret") && strings.Contains(capture.bodies[i], "Authorization") {
			t.Fatal("token leaked into object body")
		}
	}
	if !found {
		t.Fatalf("no receipt PUT found: %v", capture.puts)
	}
	// Object key is the receipt id.
	last := capture.puts[len(capture.puts)-1]
	receiptID := wrapper.Ledger().Receipts[len(wrapper.Ledger().Receipts)-1].ID
	if !strings.Contains(last, receiptID) {
		t.Fatalf("object key %q does not contain receipt id %q", last, receiptID)
	}
}

func TestObjectSinkFailureSemantics(t *testing.T) {
	capture := &objectCapture{status: http.StatusInternalServerError}
	objectServer := httptest.NewServer(capture.handler())
	defer objectServer.Close()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()

	// Object-only (no spool): failure fails the mint.
	w1 := objectSinkWrapper(t, downstream.URL, "", func(l *Ledger) {
		l.ObjectSinkURL = objectServer.URL
	})
	if resp := sinkCall(t, w1); AsMap(resp["error"]) == nil {
		t.Fatalf("object-only failure did not fail mint: %v", resp)
	}
	if len(w1.Ledger().Receipts) != 0 {
		t.Fatalf("receipt appended despite object-only failure: %d", len(w1.Ledger().Receipts))
	}
	// Spool + failing object: spool durable, mint succeeds.
	w2 := objectSinkWrapper(t, downstream.URL, t.TempDir(), func(l *Ledger) {
		l.ObjectSinkURL = objectServer.URL
	})
	if resp := sinkCall(t, w2); AsMap(resp["error"]) != nil {
		t.Fatalf("spool-backed mint failed on object error: %v", resp["error"])
	}
}

func TestObjectSinkConfigLoads(t *testing.T) {
	t.Setenv("OBJECT_CFG_TOKEN", "cfg-secret")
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
	doc["evidence_object_url"] = "https://objects.example.test/receipts"
	doc["evidence_object_token_env"] = "OBJECT_CFG_TOKEN"
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.Ledger().ObjectSinkURL != "https://objects.example.test/receipts" {
		t.Fatalf("ObjectSinkURL=%q", wrapper.Ledger().ObjectSinkURL)
	}
	if wrapper.Ledger().ObjectSinkToken != "cfg-secret" {
		t.Fatal("object token env not resolved at load")
	}
}

func TestObjectSinkS3SignsPut(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_REGION", "eu-west-1")
	var gotPath, gotAuth, gotContentHash, gotDate string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotContentHash = r.Header.Get("X-Amz-Content-Sha256")
		gotDate = r.Header.Get("X-Amz-Date")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	t.Setenv("AGENTID_S3_ENDPOINT", server.URL)

	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	sinkDir := t.TempDir()
	wrapper := sinkTestWrapper(t, downstream.URL, sinkDir)
	wrapper.config.Ledger.ObjectSinkURL = "s3://mybucket/receipts/"
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	resp := sinkCall(t, rebuilt)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("s3-backed call denied: %v", resp["error"])
	}
	last := rebuilt.Ledger().Receipts[len(rebuilt.Ledger().Receipts)-1]
	wantPath := "/mybucket/receipts/" + last.ID + ".json"
	if gotPath != wantPath {
		t.Fatalf("PUT path=%q want %q", gotPath, wantPath)
	}
	bodyHash := sha256Hex(gotBody)
	if gotContentHash != bodyHash {
		t.Fatalf("x-amz-content-sha256 %q != body hash %q", gotContentHash, bodyHash)
	}
	if gotDate == "" {
		t.Fatal("x-amz-date missing")
	}
	// Independently recompute the SigV4 signature from captured headers.
	host := strings.TrimPrefix(server.URL, "http://")
	host = strings.TrimPrefix(host, "https://")
	canonicalHeaders := "host:" + host + "\n" +
		"x-amz-content-sha256:" + gotContentHash + "\n" +
		"x-amz-date:" + gotDate + "\n"
	canonicalRequest := "PUT\n" + wantPath + "\n\n" + canonicalHeaders + "\n" +
		"host;x-amz-content-sha256;x-amz-date\n" + bodyHash
	scope := gotDate[:8] + "/eu-west-1/s3/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + gotDate + "\n" + scope + "\n" + sha256Hex([]byte(canonicalRequest))
	wantSig := sigV4Hex("test-secret-key", gotDate[:8], "eu-west-1", stringToSign)
	if !strings.Contains(gotAuth, "Signature="+wantSig) {
		t.Fatalf("Authorization %q does not contain recomputed signature %s", gotAuth, wantSig)
	}
	if !strings.Contains(gotAuth, "Credential=AKIDEXAMPLE/"+gotDate[:8]+"/eu-west-1/s3/aws4_request") {
		t.Fatalf("Authorization credential scope wrong: %q", gotAuth)
	}
}

func TestObjectSinkS3MissingCredsFailsClosed(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	os.Unsetenv("AGENTID_S3_ENDPOINT")
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := sinkTestWrapper(t, downstream.URL, "")
	wrapper.config.Ledger.ObjectSinkURL = "s3://mybucket/receipts/"
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	resp := sinkCall(t, rebuilt)
	if AsMap(resp["error"]) == nil {
		t.Fatalf("s3 mint without credentials unexpectedly succeeded: %v", resp)
	}
	if len(rebuilt.Ledger().Receipts) != 0 {
		t.Fatal("receipt appended despite S3 credential failure")
	}
}

func sha256Hex(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

func sigV4Hex(secret, date, region, stringToSign string) string {
	hmacSHA256 := func(key, data []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write(data)
		return m.Sum(nil)
	}
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	return hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))
}

func TestObjectSinkS3SignsSessionToken(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("AWS_SESSION_TOKEN", "tok-session-456")
	var gotToken, gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-Amz-Security-Token")
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	t.Setenv("AGENTID_S3_ENDPOINT", server.URL)
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := sinkTestWrapper(t, downstream.URL, t.TempDir())
	wrapper.config.Ledger.ObjectSinkURL = "s3://mybucket/receipts/"
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	resp := sinkCall(t, rebuilt)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("s3 session-token call denied: %v", resp["error"])
	}
	if gotToken != "tok-session-456" {
		t.Fatalf("security token header = %q", gotToken)
	}
	if !strings.Contains(gotAuth, "x-amz-security-token") {
		t.Fatalf("security token not signed: %q", gotAuth)
	}
}

func TestObjectSinkTokenRequiresHTTPSForNonLoopback(t *testing.T) {
	t.Setenv("OBJ_TOKEN", "obj-token")
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := dir + "/mcp.json"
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
	if err := load(map[string]any{"evidence_object_url": "http://evidence.example.com/", "evidence_object_token_env": "OBJ_TOKEN"}); err == nil {
		t.Fatal("plaintext http object sink with a bearer token loaded")
	}
	if err := load(map[string]any{"evidence_object_url": "https://evidence.example.com/", "evidence_object_token_env": "OBJ_TOKEN"}); err != nil {
		t.Fatalf("https object sink rejected: %v", err)
	}
	// No token configured: http is not carrying a credential, keep allowed.
	if err := load(map[string]any{"evidence_object_url": "http://evidence.example.com/", "evidence_object_token_env": ""}); err != nil {
		t.Fatalf("tokenless http object sink rejected: %v", err)
	}
}

func TestObjectSinkTokenEnvEmptyFailsClosed(t *testing.T) {
	t.Setenv("OBJ_TOKEN", "")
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
	doc["evidence_object_url"] = "https://evidence.example.com/"
	doc["evidence_object_token_env"] = "OBJ_TOKEN"
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMCPWrapper(configPath); err == nil {
		t.Fatal("object sink configured with an empty token env loaded (would PUT unauthenticated)")
	}
}
