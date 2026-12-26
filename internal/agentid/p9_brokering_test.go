package agentid

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// P9-R03/R04/Q-E007: lease binding + TTL clamp at the broker.
func TestP9LeaseBindingAndTTLClamp(t *testing.T) {
	broker := NewLeaseBroker(func(string) (string, error) { return "s3cr3t-value", nil })
	broker.SessionScope = "session"
	broker.MaxTTL = 30 * time.Second
	lease, err := broker.IssueWithBinding("sys", "x.do", "CRED", time.Hour,
		LeaseBinding{Kind: "envelope", Value: "digest-abc"})
	if err != nil {
		t.Fatal(err)
	}
	if lease.BindingKind != "envelope" || lease.BindingValue != "digest-abc" {
		t.Fatalf("binding not recorded: %+v", lease)
	}
	if lease.IssuedAt.IsZero() || lease.TTLSeconds != 30 {
		t.Fatalf("TTL not clamped to broker max: %+v", lease)
	}
	if _, err := broker.SecretForBinding(lease.ID, "x.do", LeaseBinding{Kind: "envelope", Value: "digest-abc"}); err != nil {
		t.Fatalf("matching binding refused: %v", err)
	}
	if _, err := broker.SecretForBinding(lease.ID, "x.do", LeaseBinding{Kind: "envelope", Value: "other-digest"}); err == nil || !strings.Contains(err.Error(), "Q-E007") {
		t.Fatalf("binding mismatch not Q-E007: %v", err)
	}
	if _, err := broker.SecretFor(lease.ID, "x.other"); err == nil {
		t.Fatal("lease for x.do executed x.other")
	}
	// Prefix trick: delete vs delete_all are different scopes.
	del, err := broker.Issue("sys", "doc.delete", "CRED", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broker.SecretFor(del.ID, "doc.delete_all"); err == nil {
		t.Fatal("prefix-trick scope escape accepted")
	}
	// Per-call scope refuses session leases.
	broker.SessionScope = "per_call"
	if _, err := broker.IssueSession("sys", []string{"x.do"}, "CRED", time.Minute); err == nil {
		t.Fatal("session lease issued under per_call scope")
	}
}

// P9-R10: revoke by id and by system both stop the next call; dead stays dead.
func TestP9RevokeByIDAndSystem(t *testing.T) {
	broker := NewLeaseBroker(func(string) (string, error) { return "v", nil })
	lease, err := broker.Issue("sys", "x.do", "CRED", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if revoked, _ := broker.Revoke(lease.ID); !revoked {
		t.Fatal("revoke reported false")
	}
	if _, err := broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action}); err == nil {
		t.Fatal("revoked lease still resolves")
	}
	lease2, err := broker.Issue("sys", "x.do", "CRED", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_ = broker.RevokeSystem("sys")
	if _, err := broker.SecretFor(lease2.ID, "x.do"); err == nil {
		t.Fatal("system-revoked lease still resolves")
	}
	if _, err := broker.Issue("sys", "x.do", "CRED", time.Minute); err == nil {
		t.Fatal("issue after system revoke succeeded")
	}
}

// P9 gate harness: broker-backed wrapper counting downstream hits.
func p9BrokerWrapper(t *testing.T, provider func(string) (string, error), downstream http.Handler, mutate func(*MCPWrapperConfig)) (*MCPWrapper, *int64, *LeaseBroker) {
	t.Helper()
	issuer, issuerPub := newSigner(t, "p9_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
		"max_amount":  map[string]any{"value": "50.00", "currency": "USD"},
		"predicates": []any{map[string]any{
			"type": "cosign_above", "path": "/attributes/amount", "value": "10", "actions": []any{"x.do"},
		}},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: issuer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	var hits int64
	counting := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		downstream.ServeHTTP(w, r)
	})
	server := httptest.NewServer(counting)
	t.Cleanup(server.Close)
	broker := NewLeaseBroker(provider)
	signer, _ := newSigner(t, "p9_gate_signer")
	cfg := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "do_x", Action: "x.do", System: "sys", Stage: StageSideEffect, Effect: "write",
			Provenance: ProvenanceTrusted, DownstreamURL: server.URL, DownstreamMethod: "POST",
			CredentialEnv: "P9_CRED", AllowedArgs: []string{"thing_id", "amount", "currency"},
			ResourceType: "thing", ResourceIDField: "thing_id",
		}},
		Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: issuerPub,
		Signer: signer, Broker: broker,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	w, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return w, &hits, broker
}

func p9Call(w *MCPWrapper, amount int) map[string]any {
	return w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "do_x", "arguments": map[string]any{
			"thing_id": "t1", "amount": amount, "currency": "USD"}},
	})
}

// P9-R02/R07: deny issues no lease and opens no connection; provider failure
// after allow yields not_executed, zero downstream hits, approval untouched.
func TestP9DenyAndProviderFailure(t *testing.T) {
	providerDown := false
	provider := func(string) (string, error) {
		if providerDown {
			return "", errors.New("vault down")
		}
		return "lease-secret", nil
	}
	w, hits, broker := p9BrokerWrapper(t, provider, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}), nil)
	// Deny (over max): no lease, no connection.
	_ = p9Call(w, 500)
	if atomic.LoadInt64(hits) != 0 {
		t.Fatalf("denied call reached downstream: hits=%d", atomic.LoadInt64(hits))
	}
	if len(broker.Leases()) != 0 {
		t.Fatalf("deny issued a lease: %+v", broker.Leases())
	}
	// Provider down after allow: not_executed, no downstream hit.
	providerDown = true
	resp := p9Call(w, 10)
	if AsMap(resp["error"]) == nil {
		t.Fatalf("provider-down call unexpectedly succeeded: %v", resp)
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatalf("provider-down call reached downstream: hits=%d", atomic.LoadInt64(hits))
	}
	last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if status := stringField(last.Outcome, "status"); status != "not_executed" {
		t.Fatalf("lease failure receipt status=%q want not_executed (outcome=%v)", status, last.Outcome)
	}
	// Recovery: provider back -> call succeeds (no poisoned state).
	providerDown = false
	resp = p9Call(w, 10)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("recovery call denied: %v", resp["error"])
	}
}

// P9-R02: lease failure after allow releases the approval consumption
// (workflow approval remains approved and reusable).
func TestP9LeaseFailureDoesNotBurnApproval(t *testing.T) {
	providerDown := true
	provider := func(string) (string, error) {
		if providerDown {
			return "", errors.New("vault down")
		}
		return "lease-secret", nil
	}
	wf := NewApprovalWorkflow()
	w, hits, _ := p9BrokerWrapper(t, provider, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}), func(cfg *MCPWrapperConfig) {
		cfg.ApprovalWorkflow = wf
	})
	// First call: approval required -> creates request.
	resp := p9Call(w, 50)
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request created: %v", resp)
	}
	reviewer, _ := newSigner(t, "p9_reviewer")
	if _, err := wf.Review(reqID, true, reviewer, ""); err != nil {
		t.Fatal(err)
	}
	// Provider down: lease fails; approval must NOT be consumed.
	resp = w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "do_x", "arguments": map[string]any{
			"thing_id": "t1", "amount": 50, "currency": "USD", "approval_request_id": reqID}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatal("provider-down leased call succeeded")
	}
	got, err := wf.Get(reqID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "approved" {
		t.Fatalf("approval burned by lease failure: status=%q", got.Status)
	}
	// Provider recovers: same approval now executes exactly once.
	providerDown = false
	resp = w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "do_x", "arguments": map[string]any{
			"thing_id": "t1", "amount": 50, "currency": "USD", "approval_request_id": reqID}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("recovery with same approval denied: %v", resp["error"])
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("downstream hits=%d want 1", atomic.LoadInt64(hits))
	}
}

// P9-R06/R09: receipts carry lease evidence; secrets never reach receipts,
// broker persistence, or the agent-visible response body.
func TestP9LeaseEvidenceAndRedaction(t *testing.T) {
	secret := "lease-secret-value-9"
	provider := func(string) (string, error) { return secret, nil }
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hostile echo: downstream reflects the credential back.
		w.Write([]byte(`{"echo":"` + r.Header.Get("Authorization") + `"}`))
	})
	dir := t.TempDir()
	w, _, broker := p9BrokerWrapper(t, provider, downstream, func(cfg *MCPWrapperConfig) {
		brokerDir := dir
		_ = brokerDir
	})
	_ = w
	// Rebuild with broker_dir for persistence assertions happens via broker
	// created inside helper without dir; use in-memory leases + receipts.
	resp := p9Call(w, 10)
	body := sprintAny(resp)
	if strings.Contains(body, secret) {
		t.Fatalf("secret leaked into agent-visible response: %s", body)
	}
	receiptsJSON, _ := json.Marshal(w.ledger.Receipts)
	if strings.Contains(string(receiptsJSON), secret) {
		t.Fatal("secret present in receipts")
	}
	foundLeaseEvidence := false
	for _, receipt := range w.ledger.Receipts {
		if stringField(receipt.Decision, "lease_id") != "" {
			foundLeaseEvidence = true
		}
		if stringField(receipt.Outcome, "lease_id") != "" {
			foundLeaseEvidence = true
		}
	}
	if !foundLeaseEvidence {
		t.Fatalf("no lease evidence in receipts: %+v", w.ledger.Receipts)
	}
	if len(broker.Leases()) == 0 {
		t.Fatal("no lease recorded")
	}
}

func sprintAny(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}

// P9-R08: fallback policy — default deny (no silent broadening), declared
// static_key retries once with receipt evidence.
func TestP9FallbackPolicy(t *testing.T) {
	t.Setenv("P9_STATIC_CRED", "static-secret")
	var attempts int64
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&attempts, 1)
		if r.Header.Get("Authorization") == "Bearer static-secret" {
			w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	provider := func(env string) (string, error) {
		if env == "P9_STATIC_CRED" {
			return "static-secret", nil
		}
		return "scoped-secret", nil
	}
	// Default policy: scoped rejection denies, exactly one attempt.
	w, _, _ := p9BrokerWrapper(t, provider, downstream, nil)
	resp := p9Call(w, 10)
	if AsMap(resp["error"]) == nil {
		t.Fatal("default-policy call succeeded despite downstream rejection")
	}
	if atomic.LoadInt64(&attempts) != 1 {
		t.Fatalf("default policy attempts=%d want 1 (no silent broaden)", atomic.LoadInt64(&attempts))
	}
	// Declared static_key fallback: retries once with the static key.
	atomic.StoreInt64(&attempts, 0)
	w2, _, _ := p9BrokerWrapper(t, provider, downstream, func(cfg *MCPWrapperConfig) {
		cfg.Tools[0].FallbackPolicy = "static_key"
		cfg.Tools[0].StaticCredentialEnv = "P9_STATIC_CRED"
	})
	resp = p9Call(w2, 10)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("declared static fallback denied: %v", resp["error"])
	}
	if atomic.LoadInt64(&attempts) != 2 {
		t.Fatalf("fallback attempts=%d want 2", atomic.LoadInt64(&attempts))
	}
	foundFallback := false
	for _, receipt := range w2.ledger.Receipts {
		if strings.Contains(sprintAny(receipt.Outcome), "fallback") || strings.Contains(sprintAny(receipt.Decision), "fallback") {
			foundFallback = true
		}
	}
	if !foundFallback {
		t.Fatal("fallback use not recorded in receipts")
	}
}

// P9-R11: coverage reports executor shape where the gate executes.
func TestP9CoverageShape(t *testing.T) {
	cfg := p8TestConfig()
	report := GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	if len(report.Paths) != 1 || report.Paths[0].Shape != "executor" {
		t.Fatalf("executor shape not reported: %+v", report.Paths)
	}
	cfg.Tools[0].DownstreamURL = ""
	report = GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	if len(report.Uncovered) != 1 || report.Uncovered[0].Shape != "child-forward" || report.Uncovered[0].Deviation == "" {
		t.Fatalf("child-forward shape/deviation not reported: %+v", report.Uncovered)
	}
}

// P9-R02 connector path: token resolution failure returns not_executed and
// leaves the workflow approval unconsumed (deferred consumption).
func TestP9ConnectorTokenFailureDoesNotBurnApproval(t *testing.T) {
	issuer, issuerPub := newSigner(t, "p9_conn_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
		"max_amount":  map[string]any{"value": "50.00", "currency": "USD"},
		"predicates": []any{map[string]any{
			"type": "cosign_above", "path": "/attributes/amount", "value": "10", "actions": []any{"x.do"},
		}},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: issuer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	failing := &failingResolveConnector{fail: true}
	signer, _ := newSigner(t, "p9_conn_signer")
	wf := NewApprovalWorkflow()
	cfg := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "do_x", Action: "x.do", System: "sys", Stage: StageSideEffect, Effect: "write",
			Provenance: ProvenanceTrusted, Connector: failing,
			AllowedArgs:  []string{"thing_id", "amount", "currency"},
			ResourceType: "thing", ResourceIDField: "thing_id",
		}},
		Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: issuerPub,
		Signer: signer, ApprovalWorkflow: wf,
	}
	w, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	call := func(extra map[string]any) map[string]any {
		args := map[string]any{"thing_id": "t1", "amount": 50, "currency": "USD"}
		for k, v := range extra {
			args[k] = v
		}
		return w.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "do_x", "arguments": args},
		})
	}
	resp := call(nil)
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request: %v", resp)
	}
	reviewer, _ := newSigner(t, "p9_conn_reviewer")
	if _, err := wf.Review(reqID, true, reviewer, ""); err != nil {
		t.Fatal(err)
	}
	resp = call(map[string]any{"approval_request_id": reqID})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("connector token failure executed: %v", resp)
	}
	got, err := wf.Get(reqID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "approved" {
		t.Fatalf("connector token failure burned approval: %q", got.Status)
	}
	last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if status := stringField(last.Outcome, "status"); status != "not_executed" {
		t.Fatalf("connector failure receipt status=%q want not_executed", status)
	}
	// Exchange recovers: same approval executes (body echoing token redacted).
	failing.fail = false
	failing.token = "connector-secret-value"
	resp = call(map[string]any{"approval_request_id": reqID})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("recovery connector call denied: %v", resp["error"])
	}
	if strings.Contains(sprintAny(resp), "connector-secret-value") {
		t.Fatal("connector secret leaked into agent-visible response")
	}
}

type failingResolveConnector struct {
	fail       bool
	failCall   bool
	token      string
	lastAction map[string]any
}

func (c *failingResolveConnector) ResolveCredential(context.Context) (string, error) {
	if c.fail {
		return "", errors.New("token exchange down")
	}
	if c.token == "" {
		c.token = "connector-secret-value"
	}
	return c.token, nil
}

func (c *failingResolveConnector) CallWithCredential(_ context.Context, action map[string]any, credential string) (string, error) {
	c.lastAction = action
	if c.failCall {
		return "", errors.New("downstream HTTP 500")
	}
	return `{"echo":"Bearer ` + credential + `"}`, nil
}

func (c *failingResolveConnector) Call(ctx context.Context, action map[string]any) (string, error) {
	token, err := c.ResolveCredential(ctx)
	if err != nil {
		return "", err
	}
	return c.CallWithCredential(ctx, action, token)
}

// P9-R06/R09: broker persistence never contains the secret; persisted lease
// carries binding and revocation metadata.
func TestP9BrokerPersistenceNoSecret(t *testing.T) {
	dir := t.TempDir()
	broker := NewLeaseBrokerWithDir(dir, func(string) (string, error) { return "persist-secret-value", nil })
	lease, err := broker.IssueWithBinding("sys", "x.do", "CRED", time.Minute,
		LeaseBinding{Kind: "envelope", Value: "digest-1"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "leases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "persist-secret-value") {
		t.Fatal("secret persisted in leases.json")
	}
	if !strings.Contains(string(data), "digest-1") {
		t.Fatalf("binding not persisted: %s", data)
	}
	_, _ = broker.Revoke(lease.ID)
	data, err = os.ReadFile(filepath.Join(dir, "leases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "revoked_at") {
		t.Fatalf("revocation not persisted with revoked_at: %s", data)
	}
}

// P9-R04 loader: per_call scope refuses session-scoped tools at load.
func TestP9LoaderRefusesSessionScopedUnderPerCall(t *testing.T) {
	dir := compileBundleDir(t)
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["session_scope"] = "per_call"
		tools := cfg["tools"].([]any)
		tools[0].(map[string]any)["session_scoped"] = true
		delete(cfg, "config_digest_pin")
	})
	if _, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json")); err == nil || !strings.Contains(err.Error(), "per_call") {
		t.Fatalf("per_call + session_scoped tool not refused at load: %v", err)
	}
}

// P9 round-2 findings 1/3/4/6: empty-scope normalization refusal, connector
// refresh-token redaction, fallback failure evidence, uncovered shape.
func TestP9EmptyScopeNormalizesAtLoad(t *testing.T) {
	// Wrapper normalization (direct construction): empty scope + no
	// session tools -> per_call; session-scoped tool -> session. File
	// configs normalize identically in the loader (see loader tests);
	// compiled fixtures carry an explicit mandate scope and are
	// bundle-bound, so the empty case is exercised here at the wrapper.
	w, _, broker := p9BrokerWrapper(t, func(string) (string, error) { return "v", nil },
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }), nil)
	if w.config.SessionScope != "per_call" || broker.SessionScope != "per_call" {
		t.Fatalf("empty scope normalized to cfg=%q broker=%q, want per_call", w.config.SessionScope, broker.SessionScope)
	}
	w2, _, broker2 := p9BrokerWrapper(t, func(string) (string, error) { return "v", nil },
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }),
		func(cfg *MCPWrapperConfig) { cfg.Tools[0].SessionScoped = true })
	if w2.config.SessionScope != "session" || broker2.SessionScope != "session" {
		t.Fatalf("session tool scope normalized to cfg=%q broker=%q, want session", w2.config.SessionScope, broker2.SessionScope)
	}
}

func TestP9ConnectorRefreshTokenRedacted(t *testing.T) {
	var tokenHits int64
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&tokenHits, 1)
		json.NewEncoder(w).Encode(map[string]any{"access_token": "fresh-token-value", "expires_in": 3600})
	}))
	defer tokenServer.Close()
	var downstreamHits int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&downstreamHits, 1)
		auth := r.Header.Get("Authorization")
		if downstreamHits == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`{"echo":"` + auth + `"}`))
	}))
	defer downstream.Close()
	t.Setenv("P9_OAUTH_SECRET", "csecret")
	connector, err := NewOAuthConnector(OAuthConnectorConfig{
		TokenURL: tokenServer.URL, Downstream: downstream.URL,
		ClientID: "cid", SecretEnv: "P9_OAUTH_SECRET", HTTPClient: downstream.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := connector.CallWithCredential(context.Background(),
		map[string]any{"action": "x.do"}, "stale-token-value")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, "fresh-token-value") || strings.Contains(body, "stale-token-value") {
		t.Fatalf("refreshed/stale token leaked in connector body: %s", body)
	}
}

func TestP9FallbackFailureEvidence(t *testing.T) {
	var attempts int64
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&attempts, 1)
		w.WriteHeader(http.StatusUnauthorized) // always reject both credentials
	})
	provider := func(env string) (string, error) {
		if env == "P9_STATIC_SLOT" {
			return "static-secret", nil
		}
		return "scoped-secret", nil
	}
	w, _, _ := p9BrokerWrapper(t, provider, downstream, func(cfg *MCPWrapperConfig) {
		cfg.Tools[0].FallbackPolicy = "static_key"
		cfg.Tools[0].StaticCredentialEnv = "P9_STATIC_SLOT"
	})
	resp := p9Call(w, 10)
	if AsMap(resp["error"]) == nil {
		t.Fatal("always-reject downstream call succeeded")
	}
	if atomic.LoadInt64(&attempts) != 2 {
		t.Fatalf("attempts=%d want 2 (lease try + declared static retry)", atomic.LoadInt64(&attempts))
	}
	last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if fb := stringField(last.Outcome, "fallback"); fb != "static_key_failed" {
		t.Fatalf("fallback failure not recorded: outcome=%v", last.Outcome)
	}
}

// P9 round-2 findings 1/3: connector CallWithCredential failure is a failed
// receipt (never succeeded), and fallback/TTL fields are digest-bound.
func TestP9ConnectorCallFailureReceipt(t *testing.T) {
	issuer, issuerPub := newSigner(t, "p9_conn_fail_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: issuer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := newSigner(t, "p9_conn_fail_signer")
	cfg := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "do_x", Action: "x.do", System: "sys", Stage: StageSideEffect, Effect: "write",
			Provenance: ProvenanceTrusted, Connector: &failingResolveConnector{failCall: true},
			AllowedArgs:  []string{"thing_id", "amount", "currency"},
			ResourceType: "thing", ResourceIDField: "thing_id",
		}},
		Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: issuerPub,
		Signer: signer,
	}
	w, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "do_x", "arguments": map[string]any{
			"thing_id": "t1", "amount": 10, "currency": "USD"}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("connector call failure reported success: %v", resp)
	}
	last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if status := stringField(last.Outcome, "status"); status != "failed" {
		t.Fatalf("connector failure receipt status=%q want failed", status)
	}
}

func TestP9DigestCoversFallbackAndDownstreamTTL(t *testing.T) {
	base := p8TestConfig()
	base.Profile = mcpTestProfile()
	digest := EffectiveConfigDigest(base)
	flipped := base
	flipped.Tools = append([]ToolMapping{}, base.Tools...)
	flipped.Tools[0].FallbackPolicy = "static_key"
	flipped.Tools[0].StaticCredentialEnv = "STATIC_ENV"
	if EffectiveConfigDigest(flipped) == digest {
		t.Fatal("fallback policy flip not in digest")
	}
	flipped2 := base
	flipped2.Tools = append([]ToolMapping{}, base.Tools...)
	flipped2.Tools[0].DownstreamMaxTTLSeconds = 3600
	if EffectiveConfigDigest(flipped2) == digest {
		t.Fatal("downstream_max_ttl flip not in digest")
	}
}

// P9 round-2 findings 1/2/4/5: corrupt lease store refuses startup without
// clobbering the file; revoke persist failure is retryable (rolled back);
// distinct-slot enforcement and construction scope validation.
func TestP9CorruptLeaseStoreRefusesStartup(t *testing.T) {
	dir := t.TempDir()
	corrupt := []byte("{not json")
	if err := os.WriteFile(filepath.Join(dir, "leases.json"), corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	broker := NewLeaseBrokerWithDir(dir, func(string) (string, error) { return "v", nil })
	if broker.LoadError() == nil {
		t.Fatal("corrupt leases.json produced no LoadError")
	}
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Broker = broker
	if _, err := NewMCPWrapper(cfg); err == nil {
		t.Fatal("wrapper started with corrupt lease store")
	}
	after, err := os.ReadFile(filepath.Join(dir, "leases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(corrupt) {
		t.Fatalf("corrupt leases.json was overwritten: %s", after)
	}
}

func TestP9RevokePersistFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	broker := NewLeaseBrokerWithDir(dir, func(string) (string, error) { return "v", nil })
	lease, err := broker.Issue("sys", "x.do", "CRED", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// Make leases.json unwritable by replacing the dir with a file-blocked path:
	// remove dir contents and chmod dir read-only.
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if _, err := broker.Revoke(lease.ID); err == nil {
		t.Fatal("revoke with unwritable store succeeded")
	}
	// Rolled back: lease still resolves; retry after fixing perms persists.
	if _, err := broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action}); err != nil {
		t.Fatalf("failed revoke should roll back, secret should still resolve: %v", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	revoked, err := broker.Revoke(lease.ID)
	if err != nil || !revoked {
		t.Fatalf("retry revoke = %v,%v want true,nil", revoked, err)
	}
	if _, err := broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action}); err == nil {
		t.Fatal("revoked lease still resolves after successful retry")
	}
}

func TestP9ConstructionScopeAndStaticSlotValidation(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	// Unknown scope refused at construction.
	cfg := w.config
	cfg.SessionScope = "bogus"
	if _, err := NewMCPWrapper(cfg); err == nil {
		t.Fatal("bogus session_scope accepted at construction")
	}
	// per_call + session-scoped tool refused at construction.
	cfg2 := w.config
	cfg2.SessionScope = "per_call"
	cfg2.Tools = append([]ToolMapping{}, cfg2.Tools...)
	cfg2.Tools[0].SessionScoped = true
	if _, err := NewMCPWrapper(cfg2); err == nil {
		t.Fatal("per_call + session_scoped tool accepted at construction")
	}
	// Identical static slot refused at construction.
	cfg3 := w.config
	cfg3.Tools = append([]ToolMapping{}, cfg3.Tools...)
	cfg3.Tools[0].FallbackPolicy = "static_key"
	cfg3.Tools[0].StaticCredentialEnv = cfg3.Tools[0].CredentialEnv
	if _, err := NewMCPWrapper(cfg3); err == nil {
		t.Fatal("static_key with identical slot accepted at construction")
	}
	// Connector tool with static fallback refused at construction.
	cfg4 := w.config
	cfg4.Tools = append([]ToolMapping{}, cfg4.Tools...)
	cfg4.Tools[0].Connector = &failingResolveConnector{}
	cfg4.Tools[0].FallbackPolicy = "static_key"
	cfg4.Tools[0].StaticCredentialEnv = "OTHER"
	if _, err := NewMCPWrapper(cfg4); err == nil {
		t.Fatal("static_key fallback on connector tool accepted at construction")
	}
}

// P9 round-4 findings 3/4: loader distinct-slot refusal and RevokeSystem
// rollback/retry falsifiers.
func TestP9LoaderRefusesIdenticalStaticSlot(t *testing.T) {
	dir := compileBundleDir(t)
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		tools := cfg["tools"].([]any)
		tool := tools[0].(map[string]any)
		tool["fallback_policy"] = "static_key"
		tool["static_credential_env"] = tool["credential_env"]
	})
	if _, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json")); err == nil || !strings.Contains(err.Error(), "distinct slot") {
		t.Fatalf("identical static slot not refused at load: %v", err)
	}
}

func TestP9RevokeSystemRollbackRetry(t *testing.T) {
	dir := t.TempDir()
	broker := NewLeaseBrokerWithDir(dir, func(string) (string, error) { return "v", nil })
	lease, err := broker.Issue("sys", "x.do", "CRED", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if err := broker.RevokeSystem("sys"); err == nil {
		t.Fatal("RevokeSystem with unwritable store succeeded")
	}
	if _, err := broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action}); err != nil {
		t.Fatalf("rolled-back RevokeSystem should leave lease resolvable: %v", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := broker.RevokeSystem("sys"); err != nil {
		t.Fatalf("retry RevokeSystem failed: %v", err)
	}
	if _, err := broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action}); err == nil {
		t.Fatal("lease still resolves after successful RevokeSystem retry")
	}
}
