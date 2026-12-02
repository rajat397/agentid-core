package agentid

import (
	"io"
	"net/http"
	"strings"
	"sync"
)

// MCPStreamableHTTPGateway is a streamable-HTTP (and plain JSON-RPC POST)
// front end reusing MCPWrapper core. It sits in front of a downstream
// tool surface; consequential calls are validated by the wrapper before
// downstream execution. No downstream credential is ever exposed to the
// caller. /healthz is unauthenticated; /mcp and /metrics require bearer
// when the wrapper has an auth token. downstreamURL is reserved for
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
	if token != "" {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	switch r.URL.Path {
	case "/mcp", "/mcp/", "/":
		g.handleMCP(w, r)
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
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, rpcError(nil, -32700, "read error", ""))
		return
	}
	value, err := DecodeJSON(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, rpcError(nil, -32700, "parse error", ""))
		return
	}
	response := g.wrapper.HandleRPC(r.Context(), AsMap(value))
	writeJSON(w, http.StatusOK, response)
}
