package agentid

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestObjectSinkS3ObjectLockHeadersSigned(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_REGION", "eu-west-1")
	var gotPath, gotAuth, gotContentHash, gotDate, gotMode, gotRetain string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotContentHash = r.Header.Get("X-Amz-Content-Sha256")
		gotDate = r.Header.Get("X-Amz-Date")
		gotMode = r.Header.Get("X-Amz-Object-Lock-Mode")
		gotRetain = r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date")
		gotBody, _ = io.ReadAll(r.Body)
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
	wrapper.config.Ledger.ObjectLockMode = "COMPLIANCE"
	wrapper.config.Ledger.ObjectLockRetainUntil = "2030-01-01T00:00:00Z"
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	resp := sinkCall(t, rebuilt)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("s3 worm call denied: %v", resp["error"])
	}
	if gotMode != "COMPLIANCE" || gotRetain != "2030-01-01T00:00:00Z" {
		t.Fatalf("lock headers mode=%q retain=%q", gotMode, gotRetain)
	}
	host := strings.TrimPrefix(server.URL, "http://")
	host = strings.TrimPrefix(host, "https://")
	bodyHash := sha256Hex(gotBody)
	canonicalHeaders := "host:" + host + "\n" +
		"x-amz-content-sha256:" + gotContentHash + "\n" +
		"x-amz-date:" + gotDate + "\n" +
		"x-amz-object-lock-mode:COMPLIANCE\n" +
		"x-amz-object-lock-retain-until-date:2030-01-01T00:00:00Z\n"
	canonicalRequest := "PUT\n" + gotPath + "\n\n" + canonicalHeaders + "\n" +
		"host;x-amz-content-sha256;x-amz-date;x-amz-object-lock-mode;x-amz-object-lock-retain-until-date\n" + bodyHash
	scope := gotDate[:8] + "/eu-west-1/s3/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + gotDate + "\n" + scope + "\n" + sha256Hex([]byte(canonicalRequest))
	wantSig := sigV4Hex("test-secret-key", gotDate[:8], "eu-west-1", stringToSign)
	if !strings.Contains(gotAuth, "Signature="+wantSig) {
		t.Fatalf("Authorization %q does not contain lock-signed signature %s", gotAuth, wantSig)
	}
}

func TestObjectLockConfigLoadsAndValidates(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := dir + "/mcp.json"
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	load := func(extra map[string]any) (*MCPWrapper, error) {
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		doc["evidence_object_url"] = "s3://mybucket/receipts/"
		for k, v := range extra {
			doc[k] = v
		}
		patched, _ := json.Marshal(doc)
		if err := os.WriteFile(configPath, patched, 0o644); err != nil {
			t.Fatal(err)
		}
		return LoadMCPWrapper(configPath)
	}
	wrapper, err := load(map[string]any{
		"evidence_object_lock_mode":         "GOVERNANCE",
		"evidence_object_lock_retain_until": "2031-06-15T12:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.Ledger.ObjectLockMode != "GOVERNANCE" || wrapper.config.Ledger.ObjectLockRetainUntil != "2031-06-15T12:00:00Z" {
		t.Fatalf("lock config = %q/%q", wrapper.config.Ledger.ObjectLockMode, wrapper.config.Ledger.ObjectLockRetainUntil)
	}
	if _, err := load(map[string]any{"evidence_object_lock_mode": "MAGIC", "evidence_object_lock_retain_until": "2031-06-15T12:00:00Z"}); err == nil {
		t.Fatal("invalid lock mode loaded")
	}
	if _, err := load(map[string]any{"evidence_object_lock_mode": "COMPLIANCE"}); err == nil {
		t.Fatal("lock mode without retain-until loaded")
	}
	if _, err := load(map[string]any{"evidence_object_lock_mode": "COMPLIANCE", "evidence_object_lock_retain_until": "not-a-date"}); err == nil {
		t.Fatal("invalid retain-until loaded")
	}
}

func TestObjectLockLockOnlyConfigValidates(t *testing.T) {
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
		_, err = LoadMCPWrapper(configPath)
		return err
	}
	// Lock-only (no evidence sink fields): invalid mode must error.
	if err := load(map[string]any{
		"evidence_object_lock_mode":         "MAGIC",
		"evidence_object_lock_retain_until": "2031-06-15T12:00:00Z",
	}); err == nil {
		t.Fatal("lock-only invalid mode loaded")
	}
	// Lock-only one-sided must error.
	if err := load(map[string]any{"evidence_object_lock_mode": "COMPLIANCE"}); err == nil {
		t.Fatal("lock-only one-sided pair loaded")
	}
	// Lock-only valid pair loads (no sink wired, nothing to enforce yet).
	if err := load(map[string]any{
		"evidence_object_lock_mode":         "COMPLIANCE",
		"evidence_object_lock_retain_until": "2031-06-15T12:00:00Z",
	}); err != nil {
		t.Fatalf("lock-only valid pair rejected: %v", err)
	}
}
