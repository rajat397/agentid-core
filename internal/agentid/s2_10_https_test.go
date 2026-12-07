package agentid

import (
	"context"
	"net/http"
	"testing"
)

func TestS2_10_StaticDownstreamHTTPS(t *testing.T) {
	w := &MCPWrapper{httpClient: http.DefaultClient}
	// http non-loopback rejected
	_, err := w.callDownstream(context.Background(), ToolMapping{DownstreamURL: "http://example.com/x"}, map[string]any{}, "x")
	if err == nil { t.Fatal("http non-loopback should reject") }
	// loopback http allowed to fail downstream, not scheme
	_, err = w.callDownstream(context.Background(), ToolMapping{DownstreamURL: "http://127.0.0.1:1/x"}, map[string]any{}, "x")
	if err != nil && err.Error() == "downstream URL must use HTTPS (or loopback http)" { t.Fatal("loopback http rejected scheme") }
}
