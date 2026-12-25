package agentid

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type otlpCapture struct {
	mu   sync.Mutex
	ch   chan map[string]any
	body []byte
}

func (c *otlpCapture) Body() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte{}, c.body...)
}

func newOTLPCapture(t *testing.T) (*OTLPExporter, *otlpCapture, *httptest.Server) {
	t.Helper()
	cap := &otlpCapture{ch: make(chan map[string]any, 4)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cap.mu.Lock()
		cap.body = body
		cap.mu.Unlock()
		var doc map[string]any
		_ = json.Unmarshal(body, &doc)
		select {
		case cap.ch <- doc:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return &OTLPExporter{Endpoint: server.URL}, cap, server
}

func firstSpan(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	spans := doc["resourceSpans"].([]any)[0].(map[string]any)["scopeSpans"].([]any)[0].(map[string]any)["spans"].([]any)
	return spans[0].(map[string]any)
}

func TestOTLPExporterPostsSpan(t *testing.T) {
	exporter, cap, _ := newOTLPCapture(t)
	tc, err := NewTraceContext()
	if err != nil {
		t.Fatal(err)
	}
	tc.AuthorityHash = AuthorityHash("ad.credit.purchase", "dlg_1", "rcp_abc")
	attrs := AgentSpanAttributes{
		Operation: "purchase_ad_credit", AgentID: "marketing-agent",
		AgentName: "marketing-agent", DelegationID: "dlg_1", Decision: "allow",
	}
	if err := exporter.ExportSpan(attrs, tc, "rcp_abc"); err != nil {
		t.Fatal(err)
	}
	select {
	case doc := <-cap.ch:
		span := firstSpan(t, doc)
		if span["traceId"] != tc.TraceID {
			t.Fatalf("traceId=%v want %s", span["traceId"], tc.TraceID)
		}
		if span["name"] != "purchase_ad_credit" {
			t.Fatalf("span name=%v", span["name"])
		}
		if body := cap.Body(); !strings.Contains(string(body), "rcp_abc") {
			t.Fatalf("receipt id missing from payload: %s", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("exporter did not POST")
	}
}

func TestWrapperEmitsDecisionSpans(t *testing.T) {
	exporter, cap, server := newOTLPCapture(t)
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	// mcpTestWrapper builds its own downstream; point exporter at capture.
	_ = exporter
	wrapper.otelExporter = exporter
	_ = server
	call := func(amount string) {
		wrapper.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase_ad_credit",
				"arguments": map[string]any{"amount": amount, "currency": "USD", "account": "acct_1"}},
		})
	}
	call("100.00")  // allow
	call("5000.00") // deny (over max)
	for i := 0; i < 2; i++ {
		select {
		case doc := <-cap.ch:
			span := firstSpan(t, doc)
			if span["name"] != "purchase_ad_credit" {
				t.Fatalf("span name=%v", span["name"])
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("missing emitted span %d", i)
		}
	}
}

func TestOTelEndpointConfigLoads(t *testing.T) {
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
	doc["otel_endpoint"] = "http://127.0.0.1:4318/v1/traces"
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.OTelEndpoint == "" {
		t.Fatal("otel_endpoint did not load into config")
	}
	if wrapper.otelExporter == nil {
		t.Fatal("otel exporter not built from config")
	}
}
