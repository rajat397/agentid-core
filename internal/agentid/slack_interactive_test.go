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
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func slackSign(secret, ts, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + ts + ":" + body))
	return "v0=" + hex.EncodeToString(mac.Sum(nil))
}

func slackInteractivePost(t *testing.T, serverURL, secret, payloadJSON string, fresh bool) int {
	t.Helper()
	ts := fmt.Sprint(time.Now().Unix())
	if !fresh {
		ts = "1000000000"
	}
	form := url.Values{"payload": {payloadJSON}}
	req, err := http.NewRequest(http.MethodPost, serverURL+"/v1/approvals/slack/interactive", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Slack-Request-Timestamp", ts)
	req.Header.Set("X-Slack-Signature", slackSign(secret, ts, form.Encode()))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func slackSetup(t *testing.T) (*MCPWrapper, *httptest.Server, string) {
	t.Helper()
	t.Setenv("APPROVAL_HTTP_TOKEN", "approval-secret")
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)
	wrapper := approvalHTTPWrapper(t, downstream.URL, durableReviewer(t))
	wrapper.config.ApprovalSlackSecret = "slack-signing-secret"
	server := httptest.NewServer(approvalMux(wrapper))
	t.Cleanup(server.Close)
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 1500, "currency": "USD"}},
	})
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request: %v", resp)
	}
	return wrapper, server, reqID
}

func TestSlackInteractiveApproveFlow(t *testing.T) {
	wrapper, server, reqID := slackSetup(t)
	payload, _ := json.Marshal(map[string]any{
		"type":    "block_actions",
		"user":    map[string]any{"id": "U12345"},
		"actions": []any{map[string]any{"action_id": "approve:" + reqID, "value": reqID}},
	})
	if code := slackInteractivePost(t, server.URL, "slack-signing-secret", string(payload), true); code != http.StatusOK {
		t.Fatalf("interactive approve status=%d", code)
	}
	got, err := wrapper.config.ApprovalWorkflow.Get(reqID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "approved" {
		t.Fatalf("status=%q after slack approve", got.Status)
	}
	if !strings.Contains(got.Notes, "U12345") {
		t.Fatalf("slack user not recorded in notes: %q", got.Notes)
	}
	if stringField(got.Approval, "approver") != "U12345" {
		t.Fatalf("slack user is not the signed approver identity: %v", got.Approval["approver"])
	}
	if assertion := AsMap(got.Approval["approver_assertion"]); assertion["source"] != "channel" ||
		assertion["subject"] != "U12345" {
		t.Fatalf("slack approver assertion = %v", got.Approval["approver_assertion"])
	}
}

func TestSlackInteractiveRejectsBadSignatureAndStale(t *testing.T) {
	_, server, reqID := slackSetup(t)
	payload, _ := json.Marshal(map[string]any{
		"type":    "block_actions",
		"user":    map[string]any{"id": "U12345"},
		"actions": []any{map[string]any{"action_id": "approve:" + reqID, "value": reqID}},
	})
	if code := slackInteractivePost(t, server.URL, "wrong-secret", string(payload), true); code != http.StatusUnauthorized {
		t.Fatalf("bad signature status=%d want 401", code)
	}
	if code := slackInteractivePost(t, server.URL, "slack-signing-secret", string(payload), false); code != http.StatusUnauthorized {
		t.Fatalf("stale timestamp status=%d want 401", code)
	}
}

func TestSlackNotifierButtonsPayload(t *testing.T) {
	var gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	notifier := &SlackWebhookNotifier{URL: server.URL, Buttons: true}
	req := &ApprovalRequest{ID: "apr_req_00000009", Action: "ad.credit.purchase", System: "meta-ads", Reason: "over threshold"}
	if err := notifier.Notify(req); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"actions"`, `"approve:apr_req_00000009"`, `"reject:apr_req_00000009"`} {
		// JSON encoding may escape; check substrings in raw body loosely.
		probe := strings.ReplaceAll(want, `"`, "")
		if !strings.Contains(gotBody, probe) {
			t.Fatalf("buttons payload missing %q: %s", want, gotBody)
		}
	}
	if !strings.Contains(gotBody, `"actions"`) {
		t.Fatalf("payload missing actions block: %s", gotBody)
	}
}

func TestSlackConfigLoads(t *testing.T) {
	t.Setenv("SLACK_SIGNING_SECRET", "shh")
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
	doc["approval_slack_signing_secret_env"] = "SLACK_SIGNING_SECRET"
	doc["approval_slack_buttons"] = true
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.ApprovalSlackSecret == "" {
		t.Fatal("slack signing secret not resolved from env at load")
	}
}

func TestSlackInteractiveRejectsMissingUserID(t *testing.T) {
	_, server, reqID := slackSetup(t)
	payload, _ := json.Marshal(map[string]any{
		"type":    "block_actions",
		"user":    map[string]any{"id": ""},
		"actions": []any{map[string]any{"action_id": "approve:" + reqID, "value": reqID}},
	})
	if code := slackInteractivePost(t, server.URL, "slack-signing-secret", string(payload), true); code != http.StatusBadRequest {
		t.Fatalf("missing slack user id status=%d want 400", code)
	}
}
