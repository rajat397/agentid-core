package agentid

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestEvidenceSIEMSinkPostsSplunkHEC(t *testing.T) {
	t.Setenv("SIEM_TOKEN", "hec-token")
	var gotAuth, gotContentType string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := sinkTestWrapper(t, downstream.URL, t.TempDir())
	wrapper.config.Ledger.SIEMURL = server.URL + "/services/collector/event"
	wrapper.config.Ledger.SIEMToken = "hec-token"
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	resp := sinkCall(t, rebuilt)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("siem-backed call denied: %v", resp["error"])
	}
	if gotAuth != "Splunk hec-token" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if gotContentType != "application/json" {
		t.Fatalf("Content-Type = %q", gotContentType)
	}
	var event map[string]any
	if err := json.Unmarshal(gotBody, &event); err != nil {
		t.Fatalf("HEC body not JSON: %v", err)
	}
	if _, ok := event["time"]; !ok {
		t.Fatalf("HEC event missing time: %v", event)
	}
	receipt, ok := event["event"].(map[string]any)
	if !ok {
		t.Fatalf("HEC event payload = %T", event["event"])
	}
	if id, _ := receipt["id"].(string); id == "" {
		t.Fatalf("HEC receipt has no id: %v", receipt)
	}
}

func TestEvidenceSIEMSinkFailures(t *testing.T) {
	t.Setenv("SIEM_TOKEN", "hec-token")
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	// Sole record + 500 → mint fails.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	wrapper := sinkTestWrapper(t, downstream.URL, t.TempDir())
	wrapper.config.Ledger.SinkDir = "" // SIEM is the sole record
	wrapper.config.Ledger.SIEMURL = server.URL
	wrapper.config.Ledger.SIEMToken = "hec-token"
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	if resp := sinkCall(t, rebuilt); AsMap(resp["error"]) == nil {
		t.Fatal("siem-only 500 did not fail the mint")
	}
	// With a durable spool, SIEM failure is best-effort.
	wrapper2 := sinkTestWrapper(t, downstream.URL, t.TempDir())
	wrapper2.config.Ledger.SIEMURL = server.URL
	wrapper2.config.Ledger.SIEMToken = "hec-token"
	rebuilt2, err := NewMCPWrapper(wrapper2.config)
	if err != nil {
		t.Fatal(err)
	}
	if resp := sinkCall(t, rebuilt2); AsMap(resp["error"]) != nil {
		t.Fatalf("siem failure beside spool denied: %v", resp["error"])
	}
}

func TestEvidenceSIEMConfigLoads(t *testing.T) {
	t.Setenv("SIEM_TOKEN", "cfg-siem-token")
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := dir + "/mcp.json"
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["evidence_siem_url"] = "https://siem.example/services/collector/event"
	doc["evidence_siem_token_env"] = "SIEM_TOKEN"
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.Ledger == nil || wrapper.config.Ledger.SIEMURL == "" || wrapper.config.Ledger.SIEMToken != "cfg-siem-token" {
		t.Fatalf("siem config not loaded: %+v", wrapper.config.Ledger)
	}
}

func TestEvidenceSIEMSinkRequiresHTTPSForNonLoopback(t *testing.T) {
	t.Setenv("SIEM_TOKEN", "hec-token")
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := dir + "/mcp.json"
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	load := func(siemURL string) error {
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		doc["evidence_siem_url"] = siemURL
		doc["evidence_siem_token_env"] = "SIEM_TOKEN"
		patched, _ := json.Marshal(doc)
		if err := os.WriteFile(configPath, patched, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := LoadMCPWrapper(configPath)
		return err
	}
	if err := load("http://siem.example.com/services/collector/event"); err == nil {
		t.Fatal("plaintext http SIEM URL with a bearer token loaded")
	}
	if err := load("https://siem.example.com/services/collector/event"); err != nil {
		t.Fatalf("https SIEM URL rejected: %v", err)
	}
}

func TestEvidenceSIEMTokenEnvEmptyFailsClosed(t *testing.T) {
	t.Setenv("SIEM_TOKEN", "")
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := dir + "/mcp.json"
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["evidence_siem_url"] = "https://siem.example.com/services/collector/event"
	doc["evidence_siem_token_env"] = "SIEM_TOKEN"
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMCPWrapper(configPath); err == nil {
		t.Fatal("SIEM configured with an empty token env loaded (would post unauthenticated)")
	}
}
