package agentid

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type objectCapture struct {
	mu     sync.Mutex
	puts   []string
	auths  []string
	bodies []string
	status int
}

func (c *objectCapture) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.puts = append(c.puts, r.Method+" "+r.URL.Path)
		c.auths = append(c.auths, r.Header.Get("Authorization"))
		c.bodies = append(c.bodies, string(body))
		c.mu.Unlock()
		if c.status != 0 {
			w.WriteHeader(c.status)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

func objectSinkWrapper(t *testing.T, downstreamURL, sinkDir string, configure func(*Ledger)) *MCPWrapper {
	t.Helper()
	t.Setenv("OBJECT_TEST_TOKEN", "object-secret")
	wrapper := sinkTestWrapper(t, downstreamURL, sinkDir)
	configure(wrapper.config.Ledger)
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	return rebuilt
}

func TestObjectSinkPutsReceipts(t *testing.T) {
	capture := &objectCapture{}
	objectServer := httptest.NewServer(capture.handler())
	defer objectServer.Close()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := objectSinkWrapper(t, downstream.URL, t.TempDir(), func(l *Ledger) {
		l.ObjectSinkURL = objectServer.URL
		l.ObjectSinkToken = "object-secret"
	})
	resp := sinkCall(t, wrapper)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("call denied: %v", resp["error"])
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(capture.puts) == 0 {
		t.Fatal("object sink received no PUTs")
	}
	found := false
	for i, p := range capture.puts {
		if strings.HasPrefix(p, "PUT /") && strings.Contains(capture.bodies[i], `"action":"ad.credit.purchase"`) {
			found = true
		}
		if capture.auths[i] != "Bearer object-secret" {
			t.Fatalf("PUT auth = %q", capture.auths[i])
		}
		if strings.Contains(capture.bodies[i], "object-secret") && strings.Contains(capture.bodies[i], "Authorization") {
			t.Fatal("token leaked into object body")
		}
	}
	if !found {
		t.Fatalf("no receipt PUT found: %v", capture.puts)
	}
	// Object key is the receipt id.
	last := capture.puts[len(capture.puts)-1]
	receiptID := wrapper.Ledger().Receipts[len(wrapper.Ledger().Receipts)-1].ID
	if !strings.Contains(last, receiptID) {
		t.Fatalf("object key %q does not contain receipt id %q", last, receiptID)
	}
}

func TestObjectSinkFailureSemantics(t *testing.T) {
	capture := &objectCapture{status: http.StatusInternalServerError}
	objectServer := httptest.NewServer(capture.handler())
	defer objectServer.Close()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()

	// Object-only (no spool): failure fails the mint.
	w1 := objectSinkWrapper(t, downstream.URL, "", func(l *Ledger) {
		l.ObjectSinkURL = objectServer.URL
	})
	if resp := sinkCall(t, w1); AsMap(resp["error"]) == nil {
		t.Fatalf("object-only failure did not fail mint: %v", resp)
	}
	if len(w1.Ledger().Receipts) != 0 {
		t.Fatalf("receipt appended despite object-only failure: %d", len(w1.Ledger().Receipts))
	}
	// Spool + failing object: spool durable, mint succeeds.
	w2 := objectSinkWrapper(t, downstream.URL, t.TempDir(), func(l *Ledger) {
		l.ObjectSinkURL = objectServer.URL
	})
	if resp := sinkCall(t, w2); AsMap(resp["error"]) != nil {
		t.Fatalf("spool-backed mint failed on object error: %v", resp["error"])
	}
}

func TestObjectSinkConfigLoads(t *testing.T) {
	t.Setenv("OBJECT_CFG_TOKEN", "cfg-secret")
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
	doc["evidence_object_url"] = "https://objects.example.test/receipts"
	doc["evidence_object_token_env"] = "OBJECT_CFG_TOKEN"
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.Ledger().ObjectSinkURL != "https://objects.example.test/receipts" {
		t.Fatalf("ObjectSinkURL=%q", wrapper.Ledger().ObjectSinkURL)
	}
	if wrapper.Ledger().ObjectSinkToken != "cfg-secret" {
		t.Fatal("object token env not resolved at load")
	}
}
