package agentid

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// ApprovalHandler exposes the approval workflow over HTTP (design §4.5):
//
//	GET  /v1/approvals?status=pending     list requests
//	GET  /v1/approvals/{id}               one request
//	POST /v1/approvals/{id}/review        {decision:"approve"|"reject", notes}
//
// Authentication reuses the wrapper bearer token: no token configured →
// 503 (fail closed, never unauthenticated approval); wrong token → 401.
// Approving additionally requires a configured reviewer signer
// (config.ApprovalReviewer); without one approve returns 503 while
// reject still works. This is the generic webhook receiver — channel-
// native transports (Slack/ticket integrations) call these endpoints.
func ApprovalHandler(wrapper *MCPWrapper) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		if !approvalAuth(wrapper, w, r) {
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
		if !approvalAuth(wrapper, w, r) {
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
			raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
			if err != nil || json.Unmarshal(raw, &body) != nil {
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
			updated, err := wf.Review(id, approve, wrapper.config.ApprovalReviewer, body.Notes)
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

func approvalAuth(wrapper *MCPWrapper, w http.ResponseWriter, r *http.Request) bool {
	token := wrapper.currentAuthToken()
	if token == "" {
		http.Error(w, "MCP auth token not configured", http.StatusServiceUnavailable)
		return false
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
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
