package agentid

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ApprovalNotifier is called after an approval request is created so a
// human can be paged in an existing channel (design §4.5). Implementations
// must be best-effort: notification failure never blocks request creation.
type ApprovalNotifier interface {
	Notify(req *ApprovalRequest) error
}

// SlackWebhookNotifier POSTs a Slack incoming-webhook message summarizing
// the request. The message carries the request id and review instructions
// only — no action links (approval still requires the authenticated
// /v1/approvals endpoints) and no payloads beyond action/system/reason.
type SlackWebhookNotifier struct {
	URL    string
	Client *http.Client
	// Buttons adds Slack block_actions Approve/Reject buttons whose
	// action_ids carry the request id (handled by the interactive
	// endpoint in approval_http.go).
	Buttons bool
}

func (n *SlackWebhookNotifier) Notify(req *ApprovalRequest) error {
	if n == nil || n.URL == "" || req == nil {
		return fmt.Errorf("slack notifier not configured")
	}
	// P7-R07: reason text is agent-influenced; label it untrusted and escape
	// Slack mrkdwn metacharacters so it renders literally, never as markup.
	reason := escapeSlackMrkdwn(req.Reason)
	text := fmt.Sprintf("Approval needed: %s on %s — [untrusted reason] %s (request %s). Review via your authenticated agentid approvals endpoint.",
		req.Action, req.System, reason, req.ID)
	message := map[string]any{"text": text}
	if n.Buttons {
		message["blocks"] = []any{
			map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": text}},
			map[string]any{"type": "actions", "elements": []any{
				map[string]any{"type": "button", "text": map[string]any{"type": "plain_text", "text": "Approve"},
					"action_id": "approve:" + req.ID, "value": req.ID, "style": "primary"},
				map[string]any{"type": "button", "text": map[string]any{"type": "plain_text", "text": "Reject"},
					"action_id": "reject:" + req.ID, "value": req.ID, "style": "danger"},
			}},
		}
	}
	payload, err := json.Marshal(message)
	if err != nil {
		return err
	}
	client := n.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Post(n.URL, "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("approval webhook HTTP %d", resp.StatusCode)
	}
	return nil
}

// escapeSlackMrkdwn escapes Slack mrkdwn metacharacters (& < > and the
// emphasis/link characters) so untrusted text renders literally.
func escapeSlackMrkdwn(s string) string {
	r := strings.NewReplacer(
		"\\", "\\\\",
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"*", "\\*",
		"_", "\\_",
		"~", "\\~",
		"`", "\\`",
		"|", "\\|",
	)
	return r.Replace(s)
}
