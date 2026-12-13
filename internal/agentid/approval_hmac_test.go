package agentid

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func hmacSign(secret, ts, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + body))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestApprovalHMACAuthFlow(t *testing.T) {
	t.Setenv("APPROVAL_HTTP_TOKEN", "approval-secret")
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := approvalHTTPWrapper(t, downstream.URL, durableReviewer(t))
	wrapper.SetAuthToken("") // HMAC-only mode
	wrapper.config.ApprovalHMACSecret = "hmac-secret"
	server := httptest.NewServer(approvalMux(wrapper))
	defer server.Close()

	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": "1500.00", "currency": "USD"}},
	})
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request: %v", resp)
	}
	body := `{"decision":"approve","notes":"ticket-42"}`
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	post := func(secret, timestamp, signature string) int {
		req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/approvals/"+reqID+"/review", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agentid-Timestamp", timestamp)
		req.Header.Set("X-Agentid-Signature", signature)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	// Bad signature → 401.
	if code := post("wrong", ts, hmacSign("wrong", ts, body)); code != http.StatusUnauthorized {
		t.Fatalf("bad-sig status=%d want 401", code)
	}
	// Stale timestamp → 401.
	stale := strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10)
	if code := post("hmac-secret", stale, hmacSign("hmac-secret", stale, body)); code != http.StatusUnauthorized {
		t.Fatalf("stale status=%d want 401", code)
	}
	// Good signature → 200 approved.
	if code := post("hmac-secret", ts, hmacSign("hmac-secret", ts, body)); code != http.StatusOK {
		t.Fatalf("good-sig status=%d want 200", code)
	}
	got, err := wrapper.config.ApprovalWorkflow.Get(reqID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "approved" {
		t.Fatalf("status=%q after HMAC approve", got.Status)
	}
}

func TestApprovalHMACConfigLoads(t *testing.T) {
	t.Setenv("APPROVAL_HMAC_SECRET", "cfg-hmac-secret")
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
	doc["approval_hmac_secret_env"] = "APPROVAL_HMAC_SECRET"
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.ApprovalHMACSecret != "cfg-hmac-secret" {
		t.Fatalf("hmac secret = %q", wrapper.config.ApprovalHMACSecret)
	}
	fmt.Sprintf("%v", wrapper)
}
