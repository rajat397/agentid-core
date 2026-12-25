package agentid

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

const maxStatusPushBody = 64 << 10

// StatusPushHandler is the authenticated HTTP status push transport (P4-R11):
// POST a signed status token (raw body or {"token": ...}) and it applies the
// same signed/monotonic/bounded contract as pull through IngestStatusPush.
func StatusPushHandler(wrapper *MCPWrapper) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleStatusPush(w, r, wrapper)
	})
}

func handleStatusPush(w http.ResponseWriter, r *http.Request, wrapper *MCPWrapper) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxStatusPushBody+1))
	if err != nil || len(data) > maxStatusPushBody {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"accepted": false, "error": "status push body too large or unreadable"})
		return
	}
	token := strings.TrimSpace(string(data))
	if strings.HasPrefix(token, "{") {
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"accepted": false, "error": "invalid JSON status push body"})
			return
		}
		token = stringField(doc, "token")
	}
	if token == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"accepted": false, "error": "status token is required"})
		return
	}
	if err := wrapper.IngestStatusPush(token); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "LC-E003") {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"accepted": false, "error": err.Error()})
		return
	}
	wrapper.mu.RLock()
	version, digest := wrapper.statusVersion, wrapper.statusDigest
	wrapper.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted": true, "version": version, "digest": digest})
}
