package agentid

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ApprovalHandler exposes the approval workflow over HTTP (design §4.5):
//
//	GET  /v1/approvals?status=pending     list requests
//	GET  /v1/approvals/{id}               one request
//	POST /v1/approvals/{id}/review        {decision:"approve"|"reject", notes}
//
// Authentication uses the approval-specific bearer token
// (config.ApprovalAuthToken, from `approval_auth_token_env` or `mcp-serve
// --approval-auth-token-env`), verified OIDC, or an HMAC signature. The MCP
// client bearer token never authorizes an approval (P5-R01). With no approval
// auth configured the endpoint returns 503 (fail closed); wrong credentials
// return 401. Approving additionally requires a configured reviewer signer
// (config.ApprovalReviewer); without one approve returns 503 while reject
// still works. This is the generic webhook receiver — channel-native
// transports (Slack/ticket integrations) call these endpoints.
func ApprovalHandler(wrapper *MCPWrapper) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/approvals/slack/interactive", (&approvalSlack{wrapper: wrapper}).handle)
	mux.HandleFunc("/v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		wrapper.reloadMu.RLock()
		defer wrapper.reloadMu.RUnlock()
		if ok, _ := approvalAuth(wrapper, w, r, nil); !ok {
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		wf := wrapper.config.ApprovalWorkflow
		if wf == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "approval workflow not configured"})
			return
		}
		writeJSON(w, http.StatusOK, wf.List(r.URL.Query().Get("status")))
	})
	mux.HandleFunc("/v1/approvals/", func(w http.ResponseWriter, r *http.Request) {
		wrapper.reloadMu.RLock()
		defer wrapper.reloadMu.RUnlock()
		var rawBody []byte
		if r.Method == http.MethodPost {
			var err error
			rawBody, err = io.ReadAll(io.LimitReader(r.Body, 1<<16))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "read error"})
				return
			}
		}
		ok, oidcSubject := approvalAuth(wrapper, w, r, rawBody)
		if !ok {
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/v1/approvals/")
		id, action := rest, ""
		if strings.HasSuffix(rest, "/review") {
			id = strings.TrimSuffix(rest, "/review")
			action = "review"
		}
		if id == "" || strings.Contains(id, "/") {
			http.NotFound(w, r)
			return
		}
		wf := wrapper.config.ApprovalWorkflow
		if wf == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "approval workflow not configured"})
			return
		}
		if action == "review" {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var body struct {
				Decision string `json:"decision"`
				Notes    string `json:"notes"`
			}
			if DecodeJSONInto(rawBody, &body) != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid review body"})
				return
			}
			approve := body.Decision == "approve"
			if !approve && body.Decision != "reject" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": `decision must be "approve" or "reject"`})
				return
			}
			if approve && wrapper.config.ApprovalReviewer == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "no approval reviewer signer configured"})
				return
			}
			notes := body.Notes
			if oidcSubject != "" {
				// Record the verified identity next to the reviewer key.
				notes = strings.TrimSpace(notes + " [oidc:" + oidcSubject + "]")
			}
			var updated *ApprovalRequest
			var err error
			if oidcSubject != "" {
				assertion := map[string]any{
					"source": "oidc", "issuer": wrapper.config.ApprovalOIDC.Issuer,
					"subject": oidcSubject,
				}
				updated, err = wf.ReviewWithAssertion(id, approve, wrapper.config.ApprovalReviewer, notes, assertion)
			} else {
				updated, err = wf.Review(id, approve, wrapper.config.ApprovalReviewer, notes)
			}
			if err != nil {
				writeApprovalError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, updated)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		req, err := wf.Get(id)
		if err != nil {
			writeApprovalError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, req)
	})
	return mux
}

// approvalAuth accepts the approval-specific bearer token, a verified OIDC
// bearer JWT, or — when an HMAC secret is configured — an
// X-Agentid-Timestamp/X-Agentid-Signature pair over ts+"."+body
// (ticket/IdP webhook callbacks, §4.5). With none configured it fails closed
// with 503. The MCP client bearer token is deliberately not accepted.
//
// It reads the wrapper configuration without locking: callers hold the
// reload read lock for the whole request.
func approvalAuth(wrapper *MCPWrapper, w http.ResponseWriter, r *http.Request, body []byte) (bool, string) {
	// P5-R01: approval authentication is separate from the MCP client token;
	// the agent-facing bearer token never authorizes an approval.
	token := wrapper.config.ApprovalAuthToken
	authorization := r.Header.Get("Authorization")
	if token != "" && subtle.ConstantTimeCompare([]byte(authorization), []byte("Bearer "+token)) == 1 {
		return true, ""
	}
	// OIDC operator identity: verified JWT, subject recorded by callers.
	if verifier := wrapper.config.ApprovalOIDC; verifier != nil && strings.HasPrefix(authorization, "Bearer ") {
		if claims, err := verifier.Verify(strings.TrimPrefix(authorization, "Bearer ")); err == nil {
			return true, stringField(claims, "sub")
		}
	}
	secret := wrapper.config.ApprovalHMACSecret
	if secret != "" {
		ts := r.Header.Get("X-Agentid-Timestamp")
		sig := r.Header.Get("X-Agentid-Signature")
		tsNum, err := strconv.ParseInt(ts, 10, 64)
		if err == nil && abs64(time.Now().Unix()-tsNum) <= 300 {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(ts + "."))
			mac.Write(body)
			expected := hex.EncodeToString(mac.Sum(nil))
			if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) == 1 {
				return true, ""
			}
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false, ""
	}
	if token == "" && wrapper.config.ApprovalOIDC == nil && wrapper.config.ApprovalHMACSecret == "" {
		http.Error(w, "approval auth not configured", http.StatusServiceUnavailable)
		return false, ""
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false, ""
}

func writeApprovalError(w http.ResponseWriter, err error) {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "unknown approval request") || strings.Contains(msg, "not found"):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": msg})
	case strings.Contains(msg, "not pending"):
		writeJSON(w, http.StatusConflict, map[string]any{"error": msg})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": msg})
	}
}

// slackInteractiveHandler handles Slack block_actions callbacks for
// approval buttons. Slack signs requests with the app signing secret
// (HMAC-SHA256 over "v0:<timestamp>:<body>"); stale (>5m) or badly
// signed requests are rejected before any workflow mutation. The human
// gesture is the Slack user; the artifact is signed server-side by the
// configured ApprovalReviewer (approve requires it, reject does not).
func (a *approvalSlack) handle(w http.ResponseWriter, r *http.Request) {
	wrapper := a.wrapper
	wrapper.reloadMu.RLock()
	defer wrapper.reloadMu.RUnlock()
	secret := wrapper.config.ApprovalSlackSecret
	if secret == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "slack signing secret not configured"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "read error"})
		return
	}
	timestamp := r.Header.Get("X-Slack-Request-Timestamp")
	sig := r.Header.Get("X-Slack-Signature")
	tsNum, terr := strconv.ParseInt(timestamp, 10, 64)
	if terr != nil || abs64(time.Now().Unix()-tsNum) > 300 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + timestamp + ":"))
	mac.Write(body)
	expected := "v0=" + hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	form, _ := url.ParseQuery(string(body))
	payloadRaw := form.Get("payload")
	if payloadRaw == "" {
		// Tests/clients may POST raw JSON instead of form encoding.
		payloadRaw = string(body)
	}
	var payload struct {
		Actions []struct {
			ActionID string `json:"action_id"`
		} `json:"actions"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := DecodeJSONInto([]byte(payloadRaw), &payload); err != nil || len(payload.Actions) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid slack payload"})
		return
	}
	parts := strings.SplitN(payload.Actions[0].ActionID, ":", 2)
	if len(parts) != 2 || (parts[0] != "approve" && parts[0] != "reject") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown action_id"})
		return
	}
	approve := parts[0] == "approve"
	reqID := parts[1]
	if strings.TrimSpace(payload.User.ID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "slack payload missing user id"})
		return
	}
	wf := wrapper.config.ApprovalWorkflow
	if wf == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "approval workflow not configured"})
		return
	}
	if approve && wrapper.config.ApprovalReviewer == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "no approval reviewer signer configured"})
		return
	}
	notes := "slack:" + payload.User.ID
	assertion := map[string]any{"source": "channel", "channel": "slack", "subject": payload.User.ID}
	updated, err := wf.ReviewWithAssertion(reqID, approve, wrapper.config.ApprovalReviewer, notes, assertion)
	if err != nil {
		writeApprovalError(w, err)
		return
	}
	verb := "Rejected"
	if approve {
		verb = "Approved"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"response_type": "ephemeral",
		"text":          fmt.Sprintf("%s %s", verb, updated.ID),
	})
}

type approvalSlack struct{ wrapper *MCPWrapper }

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
