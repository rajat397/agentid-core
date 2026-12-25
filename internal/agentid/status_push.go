package agentid

import (
	"crypto/subtle"
	"io"
	"net/http"
	"strings"
)

const maxStatusPushBody = 64 << 10

// StatusPushHandler is the authenticated HTTP status push transport (P4-R11):
// POST a signed status token (raw body or {"token": ...}) and it applies the
// same signed/monotonic/bounded contract as pull through IngestStatusPush.
// Like NewMCPHandler it fails closed (503) when no auth token is configured
// and rejects a missing/wrong bearer token (401).
func StatusPushHandler(wrapper *MCPWrapper) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authToken := wrapper.currentAuthToken()
		if authToken == "" {
			http.Error(w, "MCP auth token not configured", http.StatusServiceUnavailable)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")),
			[]byte("Bearer "+authToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		handleStatusPush(w, r, wrapper)
	})
}

func handleStatusPush(w http.ResponseWriter, r *http.Request, wrapper *MCPWrapper) {
	handleStatusPushWith(w, r, wrapper.ingestStatusPush)
}

func handleStatusPushWith(w http.ResponseWriter, r *http.Request, accept func(string) (uint64, string, error)) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxStatusPushBody+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"accepted": false, "error": "status push body unreadable"})
		return
	}
	if len(data) > maxStatusPushBody {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"accepted": false, "error": "status push body too large"})
		return
	}
	token := strings.TrimSpace(string(data))
	if strings.HasPrefix(token, "{") {
		value, err := DecodeJSON(data)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"accepted": false, "error": "invalid JSON status push body: " + err.Error()})
			return
		}
		token = stringField(AsMap(value), "token")
	}
	if token == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"accepted": false, "error": "status token is required"})
		return
	}
	version, digest, err := accept(token)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "LC-E003") {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"accepted": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted": true, "version": version, "digest": digest})
}
