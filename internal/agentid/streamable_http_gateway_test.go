package agentid

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestStreamableHTTPGatewayEnforcesGateEndToEnd(t *testing.T) {
	wrapper, downstreamCalls, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.SetAuthToken("mcp-token")
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")

	// Denied call must not reach downstream; still produce receipted error.
	deniedReq := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"purchase_ad_credit","arguments":{"amount":"5000.00","currency":"USD"}}}`)
	denied := httptest.NewRequest(http.MethodPost, "/mcp", deniedReq)
	denied.Header.Set("Authorization", "Bearer mcp-token")
	denied.Header.Set("Content-Type", "application/json")
	deniedRec := httptest.NewRecorder()
	gateway.ServeHTTP(deniedRec, denied)
	if deniedRec.Code != http.StatusOK && deniedRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("denied call unexpected status %d body=%s", deniedRec.Code, deniedRec.Body.String())
	}
	if !strings.Contains(deniedRec.Body.String(), "receipt_id") && !strings.Contains(deniedRec.Body.String(), "receipt") {
		t.Fatalf("denied call lacks receipt evidence: %s", deniedRec.Body.String())
	}
	if atomic.LoadInt64(downstreamCalls) != 0 {
		t.Fatalf("denied call reached downstream %d times", atomic.LoadInt64(downstreamCalls))
	}

	// Allowed call must reach downstream exactly once with no credential leak in response.
	allowReq := strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"purchase_ad_credit","arguments":{"amount":"100.00","currency":"USD"}}}`)
	allow := httptest.NewRequest(http.MethodPost, "/mcp", allowReq)
	allow.Header.Set("Authorization", "Bearer mcp-token")
	allow.Header.Set("Content-Type", "application/json")
	allowRec := httptest.NewRecorder()
	gateway.ServeHTTP(allowRec, allow)
	if allowRec.Code != http.StatusOK {
		t.Fatalf("allowed call failed %d %s", allowRec.Code, allowRec.Body.String())
	}
	if strings.Contains(allowRec.Body.String(), "secret-mock-token") {
		t.Fatal("downstream credential leaked in gateway response")
	}
	if !strings.Contains(allowRec.Body.String(), "receipt_id") {
		t.Fatalf("allowed call missing receipt: %s", allowRec.Body.String())
	}
	if atomic.LoadInt64(downstreamCalls) != 1 {
		t.Fatalf("allowed call must reach downstream exactly once, got %d", atomic.LoadInt64(downstreamCalls))
	}
}

func TestStreamableHTTPGatewayAuthAndHealthz(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.SetAuthToken("mcp-token")
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")

	health := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	healthRec := httptest.NewRecorder()
	gateway.ServeHTTP(healthRec, health)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("healthz failed %d", healthRec.Code)
	}

	unauth := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	unauthRec := httptest.NewRecorder()
	gateway.ServeHTTP(unauthRec, unauth)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth not rejected %d", unauthRec.Code)
	}
}

func TestStreamableHTTPGatewayRejectsTrailingJSON(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.SetAuthToken("mcp-token")
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}{"extra":1}`))
	req.Header.Set("Authorization", "Bearer mcp-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gateway.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON not rejected: %d %s", rec.Code, rec.Body.String())
	}
}

func TestStreamableHTTPGatewayRejectsUnsupportedContentType(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.SetAuthToken("mcp-token")
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer mcp-token")
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	gateway.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("unsupported content type not rejected: %d %s", rec.Code, rec.Body.String())
	}
}

func TestStreamableHTTPGatewayRejectsSpoofedJSONContentType(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.SetAuthToken("mcp-token")
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer mcp-token")
	req.Header.Set("Content-Type", "application/jsonfoo")
	rec := httptest.NewRecorder()
	gateway.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("spoofed application/jsonfoo accepted: %d", rec.Code)
	}
}

func TestStreamableHTTPGatewayRejectsOversizeBody(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.SetAuthToken("mcp-token")
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")
	// >1 MiB body
	big := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"` + strings.Repeat("x", 1<<20) + `"}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(big))
	req.Header.Set("Authorization", "Bearer mcp-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gateway.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body not rejected: %d", rec.Code)
	}
}

func TestStreamableHTTPGatewayPreservesJSONRPCIDOnApprovalError(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.SetAuthToken("mcp-token")
	wrapper.config.ApprovalWorkflow = NewApprovalWorkflow()
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")
	// approval_request_id references an approval; response id must remain 99.
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"purchase_ad_credit","arguments":{"amount":"100.00","currency":"USD","approval_request_id":"apr_nonexistent"}}}`))
	req.Header.Set("Authorization", "Bearer mcp-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gateway.ServeHTTP(rec, req)
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if fmt.Sprint(resp["id"]) != "99" {
		t.Fatalf("JSON-RPC id not preserved: got %v want 99 (%s)", resp["id"], rec.Body.String())
	}
}

func TestStreamableHTTPGatewayConcurrentCallsPreserveLedger(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.SetAuthToken("mcp-token")
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")
	const n = 8
	done := make(chan string, n)
	for i := 0; i < n; i++ {
		go func(id int) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"purchase_ad_credit","arguments":{"amount":"100.00","currency":"USD"}}}`))
			req.Header.Set("Authorization", "Bearer mcp-token")
			rec := httptest.NewRecorder()
			gateway.ServeHTTP(rec, req)
			// Extract this caller's receipt id.
			var resp map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &resp)
			rid := ""
			if result := AsMap(resp["result"]); result != nil {
				if meta := AsMap(result["_meta"]); meta != nil {
					rid = stringField(meta, "receipt_id")
				}
			}
			if errObj := AsMap(resp["error"]); errObj != nil {
				if data := AsMap(errObj["data"]); data != nil {
					rid = stringField(data, "receipt_id")
				}
			}
			done <- rid
		}(i)
	}
	seen := map[string]bool{}
	for i := 0; i < n; i++ {
		rid := <-done
		if rid == "" {
			t.Fatalf("caller %d got no receipt id", i)
		}
		if seen[rid] {
			t.Fatalf("receipt id %s returned to multiple callers", rid)
		}
		seen[rid] = true
	}
	if problems := wrapper.Ledger().VerifyChain(nil); len(problems) > 0 {
		t.Fatalf("concurrent calls broke ledger chain: %v", problems)
	}
	// S2-03: each call now emits allowed_pending + result; chain must stay valid.
	if len(wrapper.Ledger().Receipts) != 2*n {
		t.Fatalf("concurrent calls minted %d receipts, want %d", len(wrapper.Ledger().Receipts), 2*n)
	}
	if len(seen) != n {
		t.Fatalf("unique receipts %d != callers %d", len(seen), n)
	}
}

func TestStreamableHTTPGatewayReverseProxiesDownstream(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.SetAuthToken("mcp-token")
	// The reference downstream must be called with wrapper-held credential, never leak it.
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"purchase_ad_credit","arguments":{"amount":"100.00","currency":"USD"}}}`))
	req.Header.Set("Authorization", "Bearer mcp-token")
	rec := httptest.NewRecorder()
	gateway.ServeHTTP(rec, req)
	body, _ := io.ReadAll(rec.Result().Body)
	if strings.Contains(string(body), "secret-mock-token") || strings.Contains(string(body), "MOCK_ADS_CREDENTIAL") {
		t.Fatalf("credential leaked: %s", body)
	}
}
