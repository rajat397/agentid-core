package agentid

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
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

// P1-1 falsifier: gate issuance goes through the exchange provider
// when configured — the downstream sees the exchanged token, never
// the static provider secret, and the recorded lease is exchanged.
func TestGateExchangedLeaseReachesDownstream(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"gate-exchanged-tok","expires_in":120}`)
	}))
	defer tokenServer.Close()
	var gotAuth string
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	t.Setenv("EXCH_CLIENT_SECRET", "client-secret-value")
	wrapper := brokerTestWrapper(t, downstream.URL)
	wrapper.config.Broker.Exchange = &TokenExchangeProvider{
		TokenURL: tokenServer.URL, ClientID: "cid", SecretEnv: "EXCH_CLIENT_SECRET",
	}
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	resp := rebuilt.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("exchanged gated call denied: %v", resp["error"])
	}
	if gotAuth != "Bearer gate-exchanged-tok" {
		t.Fatalf("downstream Authorization = %q, want exchanged token (static secret must not be used)", gotAuth)
	}
	leases := rebuilt.config.Broker.Leases()
	if len(leases) == 0 || !leases[0].Exchanged {
		t.Fatalf("recorded lease must be exchanged: %+v", leases)
	}
}

type blockingExchanger struct {
	release chan struct{}
	entered chan struct{}
	once    sync.Once
	calls   atomic.Int32
	secret  string
}

func (e *blockingExchanger) ExchangeSecret(ctx context.Context, credentialEnv string) (string, time.Duration, error) {
	if e.calls.Add(1) == 1 {
		return e.secret, time.Minute, nil
	}
	e.once.Do(func() { close(e.entered) })
	<-e.release
	return e.secret, time.Minute, nil
}

// P3-9 falsifier: re-exchange HTTP runs outside the broker lock — a
// RevokeSystem issued while exchange is in flight completes without
// waiting for the token endpoint, and the in-flight resolve then
// fails as revoked instead of returning the secret.
func TestBrokerReexchangeOutsideLock(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	broker := NewLeaseBroker(func(env string) (string, error) { return "static", nil })
	broker.now = func() time.Time { return now }
	exchanger := &blockingExchanger{release: make(chan struct{}), entered: make(chan struct{}), secret: "exchanged-tok"}
	broker.Exchange = exchanger
	binding := LeaseBinding{Kind: "envelope", Value: "digest-x"}
	lease, err := broker.IssueWithBindingExchanged(context.Background(), "sys", "act", "TOKEN", time.Minute, binding)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate restart: secret no longer resolved in memory.
	broker.mu.Lock()
	broker.leases[lease.ID].secretResolved = false
	broker.leases[lease.ID].secret = ""
	broker.mu.Unlock()
	resolveDone := make(chan error, 1)
	go func() {
		_, err := broker.SecretForBinding(lease.ID, lease.Action, binding)
		resolveDone <- err
	}()
	// Wait until the exchange is genuinely in flight (call 2 entered
	// the blocking exchange), then RevokeSystem must complete
	// promptly (lock not held during HTTP).
	select {
	case <-exchanger.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("second exchange never entered")
	}
	revokeDone := make(chan struct{})
	go func() {
		_ = broker.RevokeSystem("sys")
		close(revokeDone)
	}()
	select {
	case <-revokeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("RevokeSystem blocked behind in-flight exchange (lock held during HTTP)")
	}
	close(exchanger.release)
	select {
	case err := <-resolveDone:
		if err == nil {
			t.Fatal("resolve after revoke during exchange must fail")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("resolve did not return after exchange release")
	}
}

// P2 falsifiers: plaintext non-loopback exchange URLs refuse at
// construction and at exchange time; redirects to plaintext refuse.
func TestExchangeTransportProtections(t *testing.T) {
	if _, err := NewTokenExchangeProvider("http://203.0.113.10/token", "cid", "SE", ""); err == nil {
		t.Fatal("plaintext non-loopback exchange URL must refuse at construction")
	}
	bad := &TokenExchangeProvider{TokenURL: "http://203.0.113.10/token", ClientID: "cid", SecretEnv: "EXCH_CLIENT_SECRET"}
	t.Setenv("EXCH_CLIENT_SECRET", "s")
	if _, _, err := bad.ExchangeSecret(context.Background(), "TOKEN"); err == nil {
		t.Fatal("plaintext exchange URL must refuse at exchange time")
	}
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://203.0.113.10/token", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	provider := &TokenExchangeProvider{TokenURL: redirector.URL, ClientID: "cid", SecretEnv: "EXCH_CLIENT_SECRET"}
	if _, _, err := provider.ExchangeSecret(context.Background(), "TOKEN"); err == nil {
		t.Fatal("redirect to plaintext must refuse")
	}
}

type countingExchanger struct{ calls atomic.Int32 }

func (e *countingExchanger) ExchangeSecret(ctx context.Context, credentialEnv string) (string, time.Duration, error) {
	e.calls.Add(1)
	return "session-exchanged-tok", time.Minute, nil
}

// P3-4 falsifiers: file-config loader wires Broker.Exchange (and
// refuses incomplete exchange config); session-scoped gate calls mint
// through exchange once and reuse the session lease.
func TestExchangeLoaderAndSessionGate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	mandatePath, toolsPath := compileFixtures(t, server.URL)
	out := t.TempDir()
	if _, _, err := CompileMandate(mandatePath, toolsPath, out); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(out, "mcp.json")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["broker"] = true
	cfg["broker_exchange_token_url"] = "https://127.0.0.1:8443/token"
	cfg["broker_exchange_client_id"] = "cid"
	cfg["broker_exchange_secret_env"] = "EXCH_CLIENT_SECRET"
	patched, _ := json.Marshal(cfg)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatalf("exchange config must load: %v", err)
	}
	if loaded.config.Broker == nil || loaded.config.Broker.Exchange == nil {
		t.Fatal("loader must wire Broker.Exchange from file config")
	}
	// Missing client id refuses load.
	cfg = map[string]any{}
	_ = json.Unmarshal(data, &cfg)
	cfg["broker"] = true
	cfg["broker_exchange_token_url"] = "https://127.0.0.1:8443/token"
	cfg["broker_exchange_secret_env"] = "EXCH_CLIENT_SECRET"
	patched2, _ := json.Marshal(cfg)
	badPath := filepath.Join(out, "bad.json")
	if err := os.WriteFile(badPath, patched2, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMCPWrapper(badPath); err == nil {
		t.Fatal("exchange config without client_id must refuse load")
	}
	// Session-scoped gate path mints through exchange once.
	var gotAuths []string
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wrapper := brokerTestWrapper(t, downstream.URL)
	wrapper.config.Tools[0].SessionScoped = true
	wrapper.config.SessionScope = "session"
	exchanger := &countingExchanger{}
	wrapper.config.Broker.Exchange = exchanger
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	call := func(id int) {
		resp := rebuilt.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": id, "method": "tools/call",
			"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": 100, "currency": "USD"}},
		})
		if AsMap(resp["error"]) != nil {
			t.Fatalf("session exchanged call denied: %v", resp["error"])
		}
	}
	call(1)
	call(2)
	if exchanger.calls.Load() != 1 {
		t.Fatalf("session lease must exchange once and reuse, got %d calls", exchanger.calls.Load())
	}
	if len(gotAuths) != 2 || gotAuths[0] != "Bearer session-exchanged-tok" || gotAuths[1] != "Bearer session-exchanged-tok" {
		t.Fatalf("downstream auths = %v, want exchanged token twice", gotAuths)
	}
}
