package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sinkTestWrapper(t *testing.T, downstreamURL, sinkDir string) *MCPWrapper {
	t.Helper()
	t.Setenv("SINK_TEST_TOKEN", "sink-secret")
	w := hookTestWrapper(t, false)
	w.config.Tools[0].DownstreamURL = downstreamURL
	w.config.Tools[0].DownstreamMethod = "POST"
	w.config.Tools[0].CredentialEnv = "SINK_TEST_TOKEN"
	w.config.Ledger = &Ledger{SinkDir: sinkDir}
	rebuilt, err := NewMCPWrapper(w.config)
	if err != nil {
		t.Fatal(err)
	}
	return rebuilt
}

func sinkCall(t *testing.T, w *MCPWrapper) map[string]any {
	t.Helper()
	return w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": json.Number("100"), "currency": "USD"}},
	})
}

func TestEvidenceSinkPersistsAndReloads(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	sinkDir := t.TempDir()
	wrapper := sinkTestWrapper(t, downstream.URL, sinkDir)
	resp := sinkCall(t, wrapper)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("call denied: %v", resp["error"])
	}
	sinkPath := filepath.Join(sinkDir, "receipts.jsonl")
	data, err := os.ReadFile(sinkPath)
	if err != nil {
		t.Fatalf("sink file missing: %v", err)
	}
	lines := strings.Count(strings.TrimSpace(string(data)), "\n") + 1
	if lines < 2 {
		t.Fatalf("expected act+result receipts in sink, got %d lines:\n%s", lines, data)
	}
	if strings.Contains(string(data), "sink-secret") {
		t.Fatal("credential leaked into evidence sink")
	}
	loaded, err := LoadLedgerFromSinkDir(sinkDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Receipts) != len(wrapper.Ledger().Receipts) {
		t.Fatalf("reloaded %d receipts, want %d", len(loaded.Receipts), len(wrapper.Ledger().Receipts))
	}
	if problems := loaded.VerifyHashes(); len(problems) > 0 {
		t.Fatalf("reloaded chain invalid: %v", problems)
	}
}

func TestEvidenceSinkFailureFailsMint(t *testing.T) {
	hits := 0
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	// SinkDir points at an existing regular file → MkdirAll/append fails.
	fileSink := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(fileSink, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper := sinkTestWrapper(t, downstream.URL, fileSink)
	resp := sinkCall(t, wrapper)
	if AsMap(resp["error"]) == nil {
		t.Fatalf("sink failure did not fail the call: %v", resp)
	}
	if hits != 0 {
		t.Fatalf("downstream hit %d times despite mint failure", hits)
	}
	if len(wrapper.Ledger().Receipts) != 0 {
		t.Fatalf("receipt appended in memory despite sink failure: %d", len(wrapper.Ledger().Receipts))
	}
}

func TestEvidenceDirConfigLoads(t *testing.T) {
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
	evidenceDir := filepath.Join(dir, "evidence")
	doc["evidence_dir"] = evidenceDir
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.Ledger().SinkDir != evidenceDir {
		t.Fatalf("ledger SinkDir = %q, want %q", wrapper.Ledger().SinkDir, evidenceDir)
	}
}
