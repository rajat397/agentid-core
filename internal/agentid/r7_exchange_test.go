package agentid

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// R7 slice (b) / D-17 falsifier: exchanged leases carry the exchanged
// token and expire at min(requested TTL, exchanged-token expiry);
// endpoint failure refuses issue.
func TestBrokerExchangeLeaseCappedByTokenExpiry(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "client_credentials" {
			http.Error(w, "bad grant", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"exchanged-tok","expires_in":120}`)
	}))
	defer tokenServer.Close()
	t.Setenv("EXCH_CLIENT_SECRET", "client-secret-value")
	broker := NewLeaseBroker(func(env string) (string, error) {
		return "static-secret-must-not-be-used", nil
	})
	broker.now = func() time.Time { return now }
	broker.Exchange = &TokenExchangeProvider{
		TokenURL: tokenServer.URL, ClientID: "cid", SecretEnv: "EXCH_CLIENT_SECRET",
	}
	binding := LeaseBinding{Kind: "envelope", Value: "digest-1"}
	lease, err := broker.IssueWithBindingExchanged(context.Background(),
		"meta-ads", "ad.credit.purchase", "TOKEN_A", time.Hour, binding)
	if err != nil {
		t.Fatal(err)
	}
	if !lease.Exchanged {
		t.Fatal("lease must be marked exchanged")
	}
	if lease.TTLSeconds != 120 {
		t.Fatalf("lease TTL = %ds, want 120 (min of requested hour and token expiry)", lease.TTLSeconds)
	}
	secret, err := broker.SecretForBinding(lease.ID, lease.Action, binding)
	if err != nil || secret != "exchanged-tok" {
		t.Fatalf("exchanged lease secret = %q, %v — want exchanged token, never the static secret", secret, err)
	}
	// Requested TTL wins when shorter than token expiry.
	broker2 := NewLeaseBroker(func(env string) (string, error) { return "static", nil })
	broker2.now = func() time.Time { return now }
	broker2.Exchange = &TokenExchangeProvider{
		TokenURL: tokenServer.URL, ClientID: "cid", SecretEnv: "EXCH_CLIENT_SECRET",
	}
	short, err := broker2.IssueWithBindingExchanged(context.Background(),
		"meta-ads", "ad.credit.purchase", "TOKEN_A", 60*time.Second, binding)
	if err != nil {
		t.Fatal(err)
	}
	if short.TTLSeconds != 60 {
		t.Fatalf("short lease TTL = %ds, want 60 (requested cap)", short.TTLSeconds)
	}
	// Endpoint failure refuses issue (fail closed, no static fallback).
	badServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer badServer.Close()
	broker.Exchange = &TokenExchangeProvider{
		TokenURL: badServer.URL, ClientID: "cid", SecretEnv: "EXCH_CLIENT_SECRET",
	}
	if _, err := broker.IssueWithBindingExchanged(context.Background(),
		"meta-ads", "ad.credit.purchase", "TOKEN_A", time.Minute, binding); err == nil {
		t.Fatal("exchange endpoint failure must refuse issue")
	}
	// No exchange provider configured: exchanged issue refuses.
	broker3 := NewLeaseBroker(func(env string) (string, error) { return "static", nil })
	if _, err := broker3.IssueWithBindingExchanged(context.Background(),
		"meta-ads", "ad.credit.purchase", "TOKEN_A", time.Minute, binding); err == nil {
		t.Fatal("exchanged issue without provider must refuse")
	}
}
