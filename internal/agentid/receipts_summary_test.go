package agentid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestReceiptsSummaryTalliesSink(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	sinkDir := t.TempDir()
	wrapper := sinkTestWrapper(t, downstream.URL, sinkDir)
	// One allowed, one over-cap denied (max_amount 2000 in fixture delegation).
	sinkCall(t, wrapper)
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": "5000.00", "currency": "USD"}},
	})
	_ = resp
	out, errOut, code := runCLI(t, "receipts", "summary", "--sink", sinkDir)
	if code != 0 {
		t.Fatalf("summary exit %d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "ad.credit.purchase") {
		t.Fatalf("summary missing action:\n%s", out)
	}
	if !strings.Contains(out, "receipts:") {
		t.Fatalf("summary missing total:\n%s", out)
	}
}

func TestReceiptsSummaryMissingSinkFails(t *testing.T) {
	if _, _, code := runCLI(t, "receipts", "summary", "--sink", filepath.Join(t.TempDir(), "nope")); code == 0 {
		t.Fatal("summary accepted missing sink dir")
	}
}
