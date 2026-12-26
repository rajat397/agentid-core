package agentid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// P18-R03/OP-E002: overload sheds as an explicit receipted denial, never
// an allow; downstream sees only the admitted call.
func TestP18OverloadShedsWithReceipt(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.MaxConcurrentCalls = 1
	cfg.Tools = append([]ToolMapping{}, w.config.Tools...)
	cfg.Tools[0].DownstreamURL = downstream.URL
	cfg.Ledger = &Ledger{}
	w2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	call := func() map[string]any {
		return w2.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
				"account": "a1", "amount": 100, "currency": "USD"}},
		})
	}
	done := make(chan map[string]any, 1)
	go func() { done <- call() }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("first call never reached downstream")
	}
	before := len(w2.ledger.Receipts)
	shed := call()
	if AsMap(shed["error"]) == nil || !strings.Contains(stringField(AsMap(shed["error"]), "message"), "OP-E002") {
		t.Fatalf("overloaded call not shed explicit: %v", shed)
	}
	if len(w2.ledger.Receipts) != before+1 {
		t.Fatalf("shed denial not receipted: before=%d after=%d", before, len(w2.ledger.Receipts))
	}
	close(release)
	first := <-done
	if AsMap(first["error"]) != nil {
		t.Fatalf("admitted call denied: %v", first["error"])
	}
}

// P18-R02: latency metrics separate decision outcomes and downstream time.
func TestP18LatencyMetricsSeparated(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer slow.Close()
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Tools = append([]ToolMapping{}, w.config.Tools...)
	cfg.Tools[0].DownstreamURL = slow.URL
	cfg.Ledger = &Ledger{}
	w2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	call := func(amount any) {
		w2.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
				"account": "a1", "amount": amount, "currency": "USD"}},
		})
	}
	call(99999) // deny (no downstream)
	call(100)   // allow (slow downstream)
	rendered := string(w2.metrics.Render())
	for _, want := range []string{
		"agentid_decision_latency_seconds_count{outcome=\"deny\"}",
		"agentid_decision_latency_seconds_count{outcome=\"allow\"}",
		"agentid_downstream_latency_seconds_count 1",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("metrics missing %q:\n%s", want, rendered)
		}
	}
}

// P18-R07: a hanging OTel exporter never changes or delays decisions.
func TestP18MetricsOutageDoesNotChangeDecisions(t *testing.T) {
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(30 * time.Second)
	}))
	defer hang.Close()
	w, downstream, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.OTelEndpoint = hang.URL
	w2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Swap in the test wrapper's downstream counter tool URL is internal;
	// use the wrapper directly with its own downstream.
	_ = downstream
	started := time.Now()
	resp := w2.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("decision changed under metrics outage: %v", resp["error"])
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("decision blocked on metrics emission: %v", elapsed)
	}
}

// P18-R04: two wrappers over shared durable stores decide consistently —
// one approval executes exactly once across replicas.
func TestP18TwoReplicasSharedStoresExactlyOnce(t *testing.T) {
	dir := t.TempDir()
	issuer, issuerPub := newSigner(t, "p18_rep_issuer")
	agentSigner, _ := newSigner(t, "p18_rep_agent")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
		"predicates": []any{map[string]any{
			"type": "cosign_above", "path": "/attributes/amount", "value": "10",
			"actions": []any{"x.do"},
		}},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: issuer, NoPQ: true, ActorPublicPEM: subPubBytes(t, agentSigner),
		})
	if err != nil {
		t.Fatal(err)
	}
	var hits int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	t.Setenv("P18_REP_SECRET", "p18-rep-secret")
	workflowDir := dir + "/workflow"
	ledgerDir := dir + "/ledger"
	makeWrapper := func() *MCPWrapper {
		wf := NewDurableApprovalWorkflow(workflowDir)
		gateSigner, _ := newSigner(t, "p18_rep_gate")
		cfg := MCPWrapperConfig{
			Tools: []ToolMapping{{
				Name: "do_x", Action: "x.do", System: "sys",
				ResourceType: "thing", ResourceIDField: "thing_id",
				AllowedArgs: []string{"thing_id", "amount", "currency"}, Stage: StageSideEffect,
				Provenance: ProvenanceTrusted, DownstreamURL: downstream.URL,
				DownstreamMethod: "POST", CredentialEnv: "P18_REP_SECRET",
			}},
			Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: issuerPub,
			Signer: gateSigner, ApprovalWorkflow: wf,
			Ledger: &Ledger{SinkDir: ledgerDir},
		}
		wrapper, err := NewMCPWrapper(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return wrapper
	}
	w1 := makeWrapper()
	w2 := makeWrapper()
	_ = w1
	call := func(w *MCPWrapper) map[string]any {
		return w.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "do_x", "arguments": map[string]any{
				"thing_id": "t1", "amount": 100, "currency": "USD"}},
		})
	}
	resp := call(w1)
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request: %v", resp)
	}
	reviewer, _ := newSigner(t, "p18_rep_reviewer")
	if _, err := w1.config.ApprovalWorkflow.Review(reqID, true, reviewer, ""); err != nil {
		t.Fatal(err)
	}
	callApproved := func(w *MCPWrapper) map[string]any {
		return w.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "do_x", "arguments": map[string]any{
				"thing_id": "t1", "amount": 100, "currency": "USD", "approval_request_id": reqID}},
		})
	}
	results := make(chan bool, 2)
	go func() { results <- AsMap(callApproved(w1)["error"]) == nil }()
	go func() { results <- AsMap(callApproved(w2)["error"]) == nil }()
	succeeded := 0
	for i := 0; i < 2; i++ {
		if <-results {
			succeeded++
		}
	}
	if succeeded != 1 || hits != 1 {
		t.Fatalf("cross-replica successes=%d downstream=%d, want exactly 1/1", succeeded, hits)
	}
}

// P18-R05: a sink chain with mixed supported schema versions (0/1/2)
// loads and verifies; an unknown future version is refused at load.
func TestP18MixedVersionSinkLoads(t *testing.T) {
	dir := t.TempDir()
	signer, _ := newSigner(t, "p18_mixed_signer")
	ledger := &Ledger{SinkDir: dir}
	r0 := p12SinkReceipt(t, signer, "v0", stringsRepeatedZero, true)
	r0.SchemaVersion = 0
	if err := ledger.Append(r0); err != nil {
		t.Fatal(err)
	}
	// Re-sign r1 over v2 body (schema included in Body for >=2).
	r1 := p12SinkReceipt(t, signer, "v2", p12HeadHash(t, r0), true)
	r1.SchemaVersion = 2
	sig, err := signer.Sign(r1.Body())
	if err != nil {
		t.Fatal(err)
	}
	r1.Signature = &sig
	r1.Signatures = nil
	r1.ID = ""
	h, err := r1.Hash()
	if err != nil {
		t.Fatal(err)
	}
	r1.ID = "rcp_" + h
	if err := ledger.Append(r1); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadLedgerFromSinkDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if problems := loaded.VerifyChain(signer.PublicKeys()); len(problems) != 0 {
		t.Fatalf("mixed-version chain problems: %v", problems)
	}
	// Unknown future version refused at verify (OP-E006 class).
	r99 := cloneReceipt(r1)
	r99.PrevHash = stringsRepeatedZero
	r99.SchemaVersion = 99
	sig99, err := signer.Sign(r99.Body())
	if err != nil {
		t.Fatal(err)
	}
	r99.Signature = &sig99
	r99.Signatures = nil
	r99.ID = ""
	h99, err := r99.Hash()
	if err != nil {
		t.Fatal(err)
	}
	r99.ID = "rcp_" + h99
	problems := (&Ledger{Receipts: []*Receipt{&r99}}).VerifyChain(signer.PublicKeys())
	found := false
	for _, p := range problems {
		if strings.Contains(p, "unsupported schema_version") {
			found = true
		}
	}
	if !found {
		t.Fatalf("v99 not refused: %v", problems)
	}
}

// P18-R03: hook entrypoint sheds under overload too (semaphore lives in
// handleRPC, shared by HandleRPC/Decide/ProcessClient dispatch).
func TestP18HookEntryPointSheds(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.MaxConcurrentCalls = 1
	cfg.Tools = append([]ToolMapping{}, w.config.Tools...)
	cfg.Tools[0].DownstreamURL = downstream.URL
	cfg.Ledger = &Ledger{}
	w2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	adapter := &ClaudeHookAdapter{wrapper: w2}
	hookCall := func() HookDecision {
		return adapter.Decide(context.Background(), hookInput(t, "purchase_ad_credit", 100))
	}
	done := make(chan HookDecision, 1)
	go func() { done <- hookCall() }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("first hook call never reached downstream")
	}
	before := len(w2.ledger.Receipts)
	shed := hookCall()
	if shed.Allow || !strings.Contains(shed.Reason, "OP-E002") {
		t.Fatalf("hook overload not shed OP-E002: %+v", shed)
	}
	if len(w2.ledger.Receipts) != before+1 {
		t.Fatalf("hook shed denial not receipted: before=%d after=%d", before, len(w2.ledger.Receipts))
	}
	close(release)
	first := <-done
	if !first.Allow {
		t.Fatalf("admitted hook call denied: %+v", first)
	}
	// File-config plumbing: max_concurrent_calls reaches the semaphore.
	if cap(w2.sem) != 1 {
		t.Fatalf("semaphore cap=%d want 1", cap(w2.sem))
	}
}

// P18-R03: proxy entrypoint sheds under overload via the shared funnel.
func TestP18ProxyEntryPointSheds(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.MaxConcurrentCalls = 1
	cfg.Tools = append([]ToolMapping{}, w.config.Tools...)
	cfg.Tools[0].DownstreamURL = downstream.URL
	cfg.Ledger = &Ledger{}
	w2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	proxy := NewMCPProxy(w2)
	callLine := []byte(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"purchase_ad_credit","arguments":{"account":"a1","amount":100,"currency":"USD"}}}`)
	done := make(chan bool, 1)
	go func() {
		forward, _ := proxy.ProcessClient(context.Background(), callLine)
		done <- forward
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("first proxy call never reached downstream")
	}
	before := len(w2.ledger.Receipts)
	forward, response := proxy.ProcessClient(context.Background(), callLine)
	if forward || !strings.Contains(string(response), "OP-E002") {
		t.Fatalf("proxy overload not shed OP-E002: forward=%v resp=%s", forward, response)
	}
	if len(w2.ledger.Receipts) != before+1 {
		t.Fatalf("proxy shed denial not receipted: before=%d after=%d", before, len(w2.ledger.Receipts))
	}
	close(release)
	<-done
}
