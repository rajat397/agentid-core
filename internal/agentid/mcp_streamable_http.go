package agentid

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
)

// MCPStreamableHTTPGateway is a streamable-HTTP (and plain JSON-RPC POST)
// front end reusing MCPWrapper core. It sits in front of a downstream
// tool surface; consequential calls are validated by the wrapper before
// downstream execution. No downstream credential is ever exposed to the
// caller. /healthz is unauthenticated; every other route (/mcp, /metrics,
// /status/push) requires the bearer auth token and the gateway fails closed
// with 503 when no auth token is configured. downstreamURL is reserved for
// gateway-level reverse-proxying of NON-consequential methods; it is
// never used to execute tools/call a second time, and mapping-level
// downstreams are handled inside MCPWrapper.
type MCPStreamableHTTPGateway struct {
	wrapper       *MCPWrapper
	downstreamURL string
	mu            sync.Mutex
}

func NewMCPStreamableHTTPGateway(wrapper *MCPWrapper, downstreamURL string) *MCPStreamableHTTPGateway {
	return &MCPStreamableHTTPGateway{wrapper: wrapper, downstreamURL: strings.TrimSpace(downstreamURL)}
}

func (g *MCPStreamableHTTPGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Health is always available for liveness.
	if r.URL.Path == "/healthz" {
		HealthCheckHandler().ServeHTTP(w, r)
		return
	}
	token := g.wrapper.currentAuthToken()
	if token == "" {
		http.Error(w, "gateway auth token not configured", http.StatusServiceUnavailable)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/mcp", "/mcp/", "/":
		g.handleMCP(w, r)
	case "/status/push":
		handleStatusPush(w, r, g.wrapper)
	case "/metrics":
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		if g.wrapper.metrics != nil {
			_, _ = w.Write(g.wrapper.metrics.Render())
		}
	default:
		http.NotFound(w, r)
	}
}

func (g *MCPStreamableHTTPGateway) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Content-Type must be a JSON media type when set (MCP requirement).
	ct := r.Header.Get("Content-Type")
	if ct != "" {
		media, _, err := mime.ParseMediaType(ct)
		if err != nil || (media != "application/json" && media != "application/json-rpc") {
			http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
			return
		}
	}
	// 1 MiB cap: reject oversize with 413 rather than truncate.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, rpcError(nil, -32700, "body too large or read error", ""))
		return
	}
	// Validate exactly one complete JSON value; reject trailing data.
	dec := json.NewDecoder(bytes.NewReader(body))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		writeJSON(w, http.StatusBadRequest, rpcError(nil, -32700, "parse error", ""))
		return
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, rpcError(nil, -32700, "trailing data after JSON value", ""))
		return
	}
	value, err := DecodeJSON(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, rpcError(nil, -32700, "parse error", ""))
		return
	}
	// Serialize HandleRPC on the gateway; MCPWrapper also serializes Act.
	g.mu.Lock()
	defer g.mu.Unlock()
	response := g.wrapper.HandleRPC(r.Context(), AsMap(value))
	writeJSON(w, http.StatusOK, response)
}
