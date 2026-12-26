package agentid

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func mustJSONMessage(t *testing.T, v any) []byte {
	t.Helper()
	d, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestWireToolsListDigestAndListChangedInvalidation(t *testing.T) {
	proxy := NewMCPProxy(proxyTestWrapper(t, false))

	// Simulate client tools/list request id 10 forwarded to server.
	listReq := []byte(`{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}`)
	fwd, resp := proxy.ProcessClient(context.Background(), listReq)
	if !fwd || resp != nil {
		t.Fatalf("tools/list not forwarded: fwd=%v resp=%s", fwd, resp)
	}
	// Server returns one tool with its inputSchema.
	serverListV1 := mustJSONMessage(t, map[string]any{
		"jsonrpc": "2.0", "id": 10,
		"result": map[string]any{"tools": []any{
			map[string]any{
				"name":        "purchase",
				"description": "buy",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"amount": map[string]any{"type": "string"},
					},
					"required": []any{"amount"},
				},
			},
		}},
	})
	if _, err := proxy.ProcessServerResponse(serverListV1); err != nil {
		t.Fatal(err)
	}
	d1 := proxy.WireToolSchemaDigest("purchase")
	if d1 == "" {
		t.Fatal("wire digest not cached after tools/list")
	}

	// Same tool with different schema must produce different digest.
	serverListV2 := mustJSONMessage(t, map[string]any{
		"jsonrpc": "2.0", "id": 11,
		"result": map[string]any{"tools": []any{
			map[string]any{
				"name":        "purchase",
				"description": "buy",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"amount":   map[string]any{"type": "string"},
						"priority": map[string]any{"type": "string"},
					},
					"required": []any{"amount", "priority"},
				},
			},
		}},
	})
	// New list request id 11.
	fwd, _ = proxy.ProcessClient(context.Background(), []byte(`{"jsonrpc":"2.0","id":11,"method":"tools/list","params":{}}`))
	if !fwd {
		t.Fatal("second tools/list not forwarded")
	}
	if _, err := proxy.ProcessServerResponse(serverListV2); err != nil {
		t.Fatal(err)
	}
	d2 := proxy.WireToolSchemaDigest("purchase")
	if d2 == d1 {
		t.Fatalf("wire digest did not change after schema update: %s", d1)
	}

	// Server notifies list changed; proxy must invalidate cache.
	notify := []byte(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`)
	if _, err := proxy.ProcessServerResponse(notify); err != nil {
		t.Fatal(err)
	}
	if got := proxy.WireToolSchemaDigest("purchase"); got != "" {
		t.Fatalf("wire digest not invalidated after list_changed: %s", got)
	}
	// After invalidation, a tools/call without fresh list must be denied
	// when the wrapper enforces W5 drift — simulate via proxy check.
	fwd, resp = proxy.ProcessClient(context.Background(), []byte(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"purchase","arguments":{"amount":100}}}`))
	if fwd {
		t.Fatal("tools/call forwarded after list_changed without fresh list fetch")
	}
	if !contains(string(resp), "denied_indeterminate") || !contains(string(resp), "receipt_id") {
		t.Fatalf("expected list-changed denial, got %s", resp)
	}
	// Fresh list fetch re-enables calls.
	fwd, _ = proxy.ProcessClient(context.Background(), []byte(`{"jsonrpc":"2.0","id":13,"method":"tools/list","params":{}}`))
	if !fwd {
		t.Fatal("fresh tools/list not forwarded after invalidation")
	}
	freshList := mustJSONMessage(t, map[string]any{
		"jsonrpc": "2.0", "id": 13,
		"result": map[string]any{"tools": []any{
			map[string]any{
				"name": "purchase",
				"inputSchema": map[string]any{
					"type":       "object",
					"properties": map[string]any{"amount": map[string]any{"type": "string"}},
					"required":   []any{"amount"},
				},
			},
		}},
	})
	if _, err := proxy.ProcessServerResponse(freshList); err != nil {
		t.Fatal(err)
	}
	if got := proxy.WireToolSchemaDigest("purchase"); got == "" {
		t.Fatal("wire digest not restored after fresh list")
	}
	fwd, resp = proxy.ProcessClient(context.Background(), []byte(`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"purchase","arguments":{"amount":100}}}`))
	if !fwd {
		t.Fatalf("tools/call not forwarded after fresh list: %s", resp)
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
