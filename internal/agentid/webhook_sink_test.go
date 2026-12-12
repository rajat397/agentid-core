package agentid

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestWebhookSinkReceivesReceipts(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhook.Close()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	sinkDir := t.TempDir()
	wrapper := sinkTestWrapper(t, downstream.URL, sinkDir)
	wrapper.config.Ledger.WebhookURL = webhook.URL
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	resp := sinkCall(t, rebuilt)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("call denied: %v", resp["error"])
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) == 0 {
		t.Fatal("webhook received nothing")
	}
	found := false
	for _, b := range bodies {
		if strings.Contains(b, `"action":"ad.credit.purchase"`) {
			found = true
		}
		if strings.Contains(b, "sink-secret") {
			t.Fatalf("webhook payload leaked credential: %s", b)
		}
	}
	if !found {
		t.Fatalf("webhook payloads missing receipt action: %v", bodies)
	}
}

func TestWebhookFailureSemantics(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()

	// Webhook-only (no spool): failure fails the mint — no durable record exists.
	w1 := sinkTestWrapper(t, downstream.URL, "")
	w1.config.Ledger.WebhookURL = failing.URL
	rebuilt1, err := NewMCPWrapper(w1.config)
	if err != nil {
		t.Fatal(err)
	}
	resp := sinkCall(t, rebuilt1)
	if AsMap(resp["error"]) == nil {
		t.Fatalf("webhook-only failure did not fail mint: %v", resp)
	}
	if len(rebuilt1.Ledger().Receipts) != 0 {
		t.Fatalf("receipt appended despite webhook-only failure: %d", len(rebuilt1.Ledger().Receipts))
	}

	// Spool + failing webhook: spool is durable, mint succeeds.
	w2 := sinkTestWrapper(t, downstream.URL, t.TempDir())
	w2.config.Ledger.WebhookURL = failing.URL
	rebuilt2, err := NewMCPWrapper(w2.config)
	if err != nil {
		t.Fatal(err)
	}
	resp = sinkCall(t, rebuilt2)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("spool-backed mint failed on webhook error: %v", resp["error"])
	}
}
