package agentid

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestFetchToolsListHTTPHandshake(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	var sessionHeaders []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var msg map[string]any
		if err := json.Unmarshal(body, &msg); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		method := stringField(msg, "method")
		mu.Lock()
		methods = append(methods, method)
		sessionHeaders = append(sessionHeaders, r.Header.Get("Mcp-Session-Id"))
		mu.Unlock()
		switch method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-123")
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "fake", "version": "0"}}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": toolsListFixture()})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	result, err := FetchToolsListHTTP(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	tools, ok := result["tools"].([]any)
	if !ok || len(tools) != 4 {
		t.Fatalf("tools = %#v", result["tools"])
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(methods, ",") != "initialize,notifications/initialized,tools/list" {
		t.Fatalf("methods = %v", methods)
	}
	// Session id from initialize is echoed on every later request.
	if sessionHeaders[1] != "sess-123" || sessionHeaders[2] != "sess-123" {
		t.Fatalf("session headers = %v", sessionHeaders)
	}
}

func TestFetchToolsListHTTPSSEResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var msg map[string]any
		json.Unmarshal(body, &msg)
		switch stringField(msg, "method") {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			id, _ := json.Marshal(msg["id"])
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":%s}\n\n", id, mustJSONString(toolsListFixture()))
		}
	}))
	defer server.Close()
	result, err := FetchToolsListHTTP(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tools, _ := result["tools"].([]any); len(tools) != 4 {
		t.Fatalf("SSE tools = %#v", result["tools"])
	}
}

func mustJSONString(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func TestFetchToolsListHTTPErrors(t *testing.T) {
	if _, err := FetchToolsListHTTP("", nil); err == nil {
		t.Fatal("empty endpoint accepted")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	if _, err := FetchToolsListHTTP(server.URL, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("401 not surfaced: %v", err)
	}
	rpcError := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var msg map[string]any
		json.Unmarshal(body, &msg)
		if stringField(msg, "method") == "tools/list" {
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "error": map[string]any{"code": -32603, "message": "boom"}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
	}))
	defer rpcError.Close()
	if _, err := FetchToolsListHTTP(rpcError.URL, nil); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("jsonrpc error not propagated: %v", err)
	}
}

func TestDoctorDiscoverLiveURLCLI(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var msg map[string]any
		json.Unmarshal(body, &msg)
		if stringField(msg, "method") == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		result := map[string]any{}
		if stringField(msg, "method") == "tools/list" {
			result = toolsListFixture()
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": result})
	}))
	defer server.Close()
	outDir := filepath.Join(t.TempDir(), "live")
	stdout, errOut, code := runCLI(t, "doctor", "--discover-live", "--trust-annotations", "--url", server.URL, "--server", "remote", "--out", outDir)
	if code != 0 {
		t.Fatalf("discover-live url exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "search_docs: read") {
		t.Fatalf("classification summary missing:\n%s", stdout)
	}
	if _, err := os.Stat(filepath.Join(outDir, "tools.json")); err != nil {
		t.Fatalf("tools.json not written: %v", err)
	}
}

func TestFetchToolsListHTTPMultiLineSSE(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var msg map[string]any
		json.Unmarshal(body, &msg)
		switch stringField(msg, "method") {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			id, _ := json.Marshal(msg["id"])
			result := mustJSONString(toolsListFixture())
			// One SSE event whose data field spans several data: lines.
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\ndata: \"id\":%s,\ndata: \"result\":%s}\n\n", id, result)
		}
	}))
	defer server.Close()
	result, err := FetchToolsListHTTP(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tools, _ := result["tools"].([]any); len(tools) != 4 {
		t.Fatalf("multi-line SSE tools = %#v", result["tools"])
	}
}
