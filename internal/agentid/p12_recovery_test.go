package agentid

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// P12-R05/CN-E003: downstream timeout is a first-class unknown outcome and
// the budget hold is NOT released (reconciliation owns it).
func TestP12DownstreamTimeoutUnknownNoRelease(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		_, _ = w.Write([]byte(`{"late":true}`))
	}))
	defer slow.Close()
	store := openTestBudgetStore(t)
	store.TTL = 300 * time.Millisecond
	wrapper := budgetWrapper(t, store, slow.URL, [][]any{
		{budgetEntry("org", 100000), budgetEntry("org/team", 100000)},
		{budgetEntry("org", 100000), budgetEntry("org/team", 100000), budgetEntry("org/team/agent", 100000)},
	})
	wrapper.httpClient.Timeout = 100 * time.Millisecond
	availBefore, _, err := store.Available("org")
	if err != nil {
		t.Fatal(err)
	}
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("timed-out call succeeded: %v", resp)
	}
	last := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	if stringField(last.Outcome, "status") != "unknown" {
		t.Fatalf("timeout outcome = %q, want unknown (receipt %+v)", stringField(last.Outcome, "status"), last.Outcome)
	}
	availAfter, _, err := store.Available("org")
	if err != nil {
		t.Fatal(err)
	}
	if availAfter >= availBefore {
		t.Fatalf("budget hold released on timeout: available %d -> %d (want still held)", availBefore, availAfter)
	}
	// Heartbeat must be stopped: reservation expiry stops advancing.
	expiry := func() int64 {
		var exp int64
		if err := store.db.QueryRow(`SELECT expires_at FROM budget_reservation ORDER BY rowid DESC LIMIT 1`).Scan(&exp); err != nil {
			t.Fatal(err)
		}
		return exp
	}
	first := expiry()
	time.Sleep(400 * time.Millisecond)
	if second := expiry(); second != first {
		t.Fatalf("heartbeat still extending after timeout: expiry %d -> %d", first, second)
	}
}

// P12-R04: orphaned allowed_pending intent with no execution evidence
// recovers as not_executed; recovery is idempotent.
func TestP12OrphanRecoveryNotExecuted(t *testing.T) {
	w, downstream, rootPub := mcpTestWrapper(t, "", nil, nil)
	_ = downstream
	action := map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads", "stage": StageSideEffect,
		"account": "a1", "amount": 100, "currency": "USD", "nonce": "orphan-nonce-1",
	}
	receipt, result, err := Act(w.ledger, w.config.Chain, action, w.config.Profile, rootPub, ActOptions{
		Signer: w.config.Signer, At: time.Now().UTC().Format(timeLayout),
	})
	if err != nil || result.Outcome != "valid" {
		t.Fatalf("intent Act = %v %+v", err, result)
	}
	if stringField(receipt.Outcome, "status") != "allowed_pending" {
		t.Fatalf("intent status = %q", stringField(receipt.Outcome, "status"))
	}
	before := len(w.ledger.Receipts)
	recovered, err := w.RecoverOrphanedIntents()
	if err != nil {
		t.Fatal(err)
	}
	if recovered != 1 || len(w.ledger.Receipts) != before+1 {
		t.Fatalf("recovered=%d receipts %d->%d", recovered, before, len(w.ledger.Receipts))
	}
	last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if stringField(last.Outcome, "status") != "not_executed" {
		t.Fatalf("orphan recovery status = %q, want not_executed", stringField(last.Outcome, "status"))
	}
	again, err := w.RecoverOrphanedIntents()
	if err != nil || again != 0 {
		t.Fatalf("recovery not idempotent: again=%d err=%v", again, err)
	}
}

// P12-R04/CN-E005: orphaned intent with an in-flight budget hold recovers
// as unknown, never succeeded.
func TestP12OrphanRecoveryUnknownWhenInFlight(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	store := openTestBudgetStore(t)
	wrapper := budgetWrapper(t, store, server.URL, [][]any{
		{budgetEntry("org", 100000), budgetEntry("org/team", 100000)},
		{budgetEntry("org", 100000), budgetEntry("org/team", 100000), budgetEntry("org/team/agent", 100000)},
	})
	action := map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads", "stage": StageSideEffect,
		"amount": 100, "currency": "USD", "nonce": "orphan-nonce-2",
		"budget_key": "org/team/agent/session",
	}
	receipt, result, err := Act(wrapper.ledger, wrapper.config.Chain, action, wrapper.config.Profile, wrapper.config.RootKeyPEM, ActOptions{
		Signer: wrapper.config.Signer, At: time.Now().UTC().Format(timeLayout),
	})
	if err != nil || result.Outcome != "valid" {
		t.Fatalf("intent Act = %v %+v", err, result)
	}
	digest := stringField(receipt.Decision, "envelope_digest")
	reservation, err := store.ReserveAction("org/team/agent/session", 100, digest, "orphan-nonce-2")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MarkInFlight(reservation.Token, digest); err != nil {
		t.Fatal(err)
	}
	recovered, err := wrapper.RecoverOrphanedIntents()
	if err != nil || recovered != 1 {
		t.Fatalf("recovered=%d err=%v", recovered, err)
	}
	last := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	if stringField(last.Outcome, "status") != "unknown" {
		t.Fatalf("in-flight orphan recovery status = %q, want unknown", stringField(last.Outcome, "status"))
	}
}

// P12-R08/CN-E007: production consequential load without a durable
// approval consumption store is refused; with one it loads.
func TestP12ProductionApprovalStoreRefusal(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Fleet = "production"
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "CN-E007") {
		t.Fatalf("production without durable approval store loaded: %v", err)
	}
	cfg.ApprovalStoreDir = t.TempDir()
	// Fresh ledger so the durable dir is the only store. The CN-E007 gate
	// passes; loading then stops at the dev-key production refusal, which
	// proves the durable-store gate specifically is satisfied.
	cfg.Ledger = &Ledger{}
	if _, err := NewMCPWrapper(cfg); err == nil || strings.Contains(err.Error(), "CN-E007") {
		t.Fatalf("production with durable approval store: err=%v, want dev-key refusal (CN-E007 passed)", err)
	}
}

// P12-R02: N parallel gate calls with one approval reach downstream at
// most once (exactly once on the successful path).
func TestP12ParallelSameApprovalExactlyOnce(t *testing.T) {
	t.Setenv("P12_PAR_SECRET", "p12-par-secret")
	issuer, issuerPub := newSigner(t, "p12_par_issuer")
	agentSigner, _ := newSigner(t, "p12_par_agent")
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
	var hits atomic.Int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wf := NewApprovalWorkflow()
	gateSigner, _ := newSigner(t, "p12_par_signer")
	w, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "do_x", Action: "x.do", System: "sys",
			ResourceType: "thing", ResourceIDField: "thing_id",
			AllowedArgs: []string{"thing_id", "amount", "currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, DownstreamURL: downstream.URL,
			DownstreamMethod: "POST", CredentialEnv: "P12_PAR_SECRET",
		}},
		Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: issuerPub,
		Signer: gateSigner, ApprovalWorkflow: wf,
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(extra map[string]any) map[string]any {
		args := map[string]any{"thing_id": "t1", "amount": 100, "currency": "USD"}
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
		t.Fatalf("no approval request created: %v", resp)
	}
	reviewer, _ := newSigner(t, "p12_par_reviewer")
	if _, err := wf.Review(reqID, true, reviewer, ""); err != nil {
		t.Fatal(err)
	}
	results := make([]bool, 16)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			r := call(map[string]any{"approval_request_id": reqID})
			results[slot] = AsMap(r["error"]) == nil
		}(i)
	}
	wg.Wait()
	successes := 0
	for _, ok := range results {
		if ok {
			successes++
		}
	}
	if successes != 1 || hits.Load() != 1 {
		t.Fatalf("parallel same-approval gate successes=%d downstream=%d, want exactly 1/1", successes, hits.Load())
	}
}

// P12-R06: no documentation claims exactly-once downstream execution
// without an explicit negation on the same line.
func TestP12NoExactlyOnceDownstreamClaims(t *testing.T) {
	violations := scanExactlyOnceClaims(t)
	if len(violations) != 0 {
		t.Fatalf("unqualified exactly-once claims:\n%s", strings.Join(violations, "\n"))
	}
}

// scanExactlyOnceClaims is a lint tripwire for unqualified exactly-once
// downstream claims in docs (window negation; P12-R06).
func scanExactlyOnceClaims(t *testing.T) []string {
	t.Helper()
	var violations []string
	roots := []string{"..", "../.."}
	for _, root := range roots {
		docsDir := filepath.Join(root, "docs")
		if _, err := os.ReadDir(docsDir); err != nil {
			continue
		}
		var walk func(dir string)
		walk = func(dir string) {
			items, err := os.ReadDir(dir)
			if err != nil {
				return
			}
			for _, item := range items {
				path := filepath.Join(dir, item.Name())
				if item.IsDir() {
					walk(path)
					continue
				}
				if !strings.HasSuffix(item.Name(), ".md") {
					continue
				}
				data, err := os.ReadFile(path)
				if err != nil {
					continue
				}
				lines := strings.Split(string(data), "\n")
				for lineNo, line := range lines {
					lower := strings.ToLower(line)
					if !strings.Contains(lower, "exactly-once") && !strings.Contains(lower, "exactly once") &&
						!strings.Contains(lower, "exactly one effect") && !strings.Contains(lower, "executes downstream once") &&
						!strings.Contains(lower, "execute downstream once") && !strings.Contains(lower, "executes a single time") {
						continue
					}
					window := lower
					if lineNo > 0 {
						window += "\n" + strings.ToLower(lines[lineNo-1])
					}
					if lineNo+1 < len(lines) {
						window += "\n" + strings.ToLower(lines[lineNo+1])
					}
					negated := false
					for _, tok := range []string{"not ", "no exactly", "no `exactly", "not\n", "remains p12", "cannot", "can't", "never", "unproven", "impossible", "must not", "not claimed", "not claimable", "idempotency over", "fails the", "rejected: not", "at-most", "at most"} {
						if strings.Contains(window, tok) {
							negated = true
							break
						}
					}
					if negated {
						continue
					}
					violations = append(violations, filepath.Join(path, itoaForLine(lineNo+1))+": "+line)
				}
			}
		}
		walk(docsDir)
		if readme, err := os.ReadFile(filepath.Join(root, "README.md")); err == nil {
			for lineNo, line := range strings.Split(string(readme), "\n") {
				lower := strings.ToLower(line)
				if !strings.Contains(lower, "exactly-once") && !strings.Contains(lower, "exactly once") &&
					!strings.Contains(lower, "exactly one effect") && !strings.Contains(lower, "executes downstream once") &&
					!strings.Contains(lower, "execute downstream once") && !strings.Contains(lower, "executes a single time") {
					continue
				}
				if strings.Contains(lower, "not ") || strings.Contains(lower, "no ") || strings.Contains(lower, "never") ||
					strings.Contains(lower, "at-most") || strings.Contains(lower, "at most") {
					continue
				}
				violations = append(violations, filepath.Join(root, "README.md")+":"+itoaForLine(lineNo+1)+": "+line)
			}
		}
		if len(violations) > 0 {
			break
		}
	}
	return violations
}

func itoaForLine(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for n > 0 {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
	}
	return digits
}

// P12-R10: kill -9 between execute and result-append recovers as unknown
// (never succeeded) after restart on the same durable dirs.
func TestP12Kill9CrashRecovery(t *testing.T) {
	if mode := os.Getenv("P12_CHILD_MODE"); mode != "" {
		p12ChildMain(mode)
		return
	}
	if testing.Short() {
		t.Skip("kill-9 subprocess matrix skipped in -short mode")
	}
	dir := t.TempDir()
	childEnv := func(mode string) []string {
		return append(os.Environ(), "P12_CHILD_MODE="+mode, "P12_CHILD_DIR="+dir)
	}
	crash := exec.Command(os.Args[0], "-test.run=^TestP12Kill9CrashRecovery$", "-test.timeout=120s")
	crash.Env = childEnv("crash")
	if err := crash.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "downstream-entered")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = crash.Process.Kill()
			t.Fatalf("child never reached downstream; dir contents: %v", dirEntries(t, dir))
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := crash.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := crash.Wait(); err == nil {
		t.Fatal("killed child exited cleanly")
	}
	recoverCmd := exec.Command(os.Args[0], "-test.run=^TestP12Kill9CrashRecovery$", "-test.timeout=120s")
	recoverCmd.Env = childEnv("recover")
	out, err := recoverCmd.Output()
	if err != nil {
		t.Fatalf("recover child failed: %v (%s)", err, out)
	}
	if !strings.Contains(string(out), "P12RECOVERED unknown") {
		t.Fatalf("recovery outcome = %s, want unknown", out)
	}
	// Chain verifies end to end after recovery.
	ledger, err := LoadLedgerFromSinkDir(filepath.Join(dir, "sink"))
	if err != nil {
		t.Fatal(err)
	}
	signerPEM, err := os.ReadFile(filepath.Join(dir, "signer.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := os.ReadFile(filepath.Join(dir, "signer.pub"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewDevSigner(signerPEM, pubPEM, "p12_child_signer")
	if err != nil {
		t.Fatal(err)
	}
	problems := ledger.VerifyChain(signer.PublicKeys())
	// The dev PQ leg is a per-process random key (pq.go DefaultPQSigner):
	// the child's additional signature cannot verify in this process by
	// design. Every other chain check must pass.
	for _, problem := range problems {
		if !strings.Contains(problem, "additional signature") {
			t.Fatalf("chain broken after kill-9 recovery: %v", problems)
		}
	}
	last := ledger.Receipts[len(ledger.Receipts)-1]
	if stringField(last.Outcome, "status") != "unknown" {
		t.Fatalf("final outcome = %q, want unknown (never succeeded)", stringField(last.Outcome, "status"))
	}
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// p12ChildMain runs inside the test binary subprocess (P12_CHILD_MODE set).
func p12ChildMain(mode string) {
	dir := os.Getenv("P12_CHILD_DIR")
	fail := func(err error) {
		fmt.Println("P12CHILDERROR:", err.Error())
		os.Exit(3)
	}
	signerPath := filepath.Join(dir, "signer.pem")
	pubPath := filepath.Join(dir, "signer.pub")
	issuerPubPath := filepath.Join(dir, "issuer.pub")
	var signer *DevSigner
	var issuerPub []byte
	if _, err := os.Stat(signerPath); os.IsNotExist(err) {
		generated, pub, gerr := GenerateKeyPair()
		if gerr != nil {
			fail(gerr)
		}
		_, ipub, gerr := GenerateKeyPair()
		if gerr != nil {
			fail(gerr)
		}
		issuerPub = ipub
		s, gerr := NewDevSigner(generated, pub, "p12_child_signer")
		if gerr != nil {
			fail(gerr)
		}
		signer = s
		if err := os.WriteFile(signerPath, generated, 0600); err != nil {
			fail(err)
		}
		if err := os.WriteFile(pubPath, pub, 0600); err != nil {
			fail(err)
		}
		if err := os.WriteFile(issuerPubPath, ipub, 0600); err != nil {
			fail(err)
		}
		// Delegate signing needs the issuer private key: regenerate properly below.
		_ = signer
	}
	// Deterministic key reconstruction: the delegation issuer is the signer itself.
	signerPEM, err := os.ReadFile(signerPath)
	if err != nil {
		fail(err)
	}
	pubPEM, err := os.ReadFile(pubPath)
	if err != nil {
		fail(err)
	}
	signer, err = NewDevSigner(signerPEM, pubPEM, "p12_child_signer")
	if err != nil {
		fail(err)
	}
	issuerPub = pubPEM
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}},
		"budgets": []any{
			budgetEntry("org", 100000), budgetEntry("org/team", 100000), budgetEntry("org/team/agent", 100000),
		},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "usr"}, "spender-agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		fail(err)
	}
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "crash" {
			_ = os.WriteFile(filepath.Join(dir, "downstream-entered"), []byte("x"), 0600)
			select {} // block forever; parent SIGKILLs us here
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	os.Setenv("P12_CHILD_CREDENTIAL", "p12-child-secret")
	store, err := OpenBudgetStore(filepath.Join(dir, "budget"))
	if err != nil {
		fail(err)
	}
	defer store.Close()
	var ledger *Ledger
	if mode == "recover" {
		ledger, err = LoadLedgerFromSinkDir(filepath.Join(dir, "sink"))
		if err != nil {
			fail(err)
		}
	} else {
		ledger = &Ledger{SinkDir: filepath.Join(dir, "sink")}
	}
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
			AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, BudgetKey: "org/team/agent/session",
			DownstreamURL: downstream.URL, CredentialEnv: "P12_CHILD_CREDENTIAL",
		}},
		Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: issuerPub,
		Signer: signer, BudgetStore: store, Ledger: ledger,
	})
	if err != nil {
		fail(err)
	}
	if mode == "recover" {
		last := ledger.Receipts[len(ledger.Receipts)-1]
		fmt.Println("P12RECOVERED", stringField(last.Outcome, "status"))
		os.Exit(0)
	}
	wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"amount": 100, "currency": "USD"}},
	})
	os.Exit(0)
}

// P12-R04: recovery is intent-keyed, not positional. Chain [A,B,R(A)]
// recovers B only; A stays untouched.
func TestP12RecoveryIntentKeyedMultiIntent(t *testing.T) {
	w, _, rootPub := mcpTestWrapper(t, "", nil, nil)
	mint := func(nonce string) *Receipt {
		action := map[string]any{
			"action": "ad.credit.purchase", "system": "meta-ads", "stage": StageSideEffect,
			"account": "a1", "amount": 100, "currency": "USD", "nonce": nonce,
		}
		receipt, result, err := Act(w.ledger, w.config.Chain, action, w.config.Profile, rootPub, ActOptions{
			Signer: w.config.Signer, At: time.Now().UTC().Format(timeLayout),
		})
		if err != nil || result.Outcome != "valid" {
			t.Fatalf("intent Act = %v %+v", err, result)
		}
		return receipt
	}
	intentA := mint("multi-a")
	intentB := mint("multi-b")
	// T1 finishes after T2's intent landed: result receipt keys to A.
	if err := w.appendDownstreamResult(intentA, "succeeded", "ok", true, false); err != nil {
		t.Fatal(err)
	}
	before := len(w.ledger.Receipts)
	recovered, err := w.RecoverOrphanedIntents()
	if err != nil || recovered != 1 {
		t.Fatalf("recovered=%d err=%v, want exactly B", recovered, err)
	}
	last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if stringField(last.Outcome, "intent_receipt_id") != intentB.ID {
		t.Fatalf("recovered intent = %q, want B %q", stringField(last.Outcome, "intent_receipt_id"), intentB.ID)
	}
	if stringField(last.Outcome, "status") != "not_executed" {
		t.Fatalf("B recovery status = %q", stringField(last.Outcome, "status"))
	}
	if len(w.ledger.Receipts) != before+1 {
		t.Fatalf("recovery appended %d receipts, want 1", len(w.ledger.Receipts)-before)
	}
}

type p12TimeoutConnector struct{}

func (p12TimeoutConnector) Call(context.Context, map[string]any) (string, error) {
	return "", fmt.Errorf("upstream rpc: %w", context.DeadlineExceeded)
}
func (p12TimeoutConnector) ResolveCredential(context.Context) (string, error) { return "tok-x", nil }
func (p12TimeoutConnector) CallWithCredential(context.Context, map[string]any, string) (string, error) {
	return "", fmt.Errorf("upstream rpc: %w", context.DeadlineExceeded)
}

// P12-R05: connector deadline errors classify unknown too (no release).
func TestP12ConnectorTimeoutUnknown(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Ledger = &Ledger{}
	cfg.DownstreamTimeout = 123 * time.Millisecond
	cfg.Tools = append([]ToolMapping{}, w.config.Tools...)
	cfg.Tools[0].Connector = p12TimeoutConnector{}
	cfg.Tools[0].DownstreamURL = ""
	cfg.Tools[0].CredentialEnv = ""
	w2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if w2.httpClient.Timeout != 123*time.Millisecond {
		t.Fatalf("DownstreamTimeout config not wired: httpClient.Timeout=%v", w2.httpClient.Timeout)
	}
	resp := w2.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("connector timeout succeeded: %v", resp)
	}
	last := w2.ledger.Receipts[len(w2.ledger.Receipts)-1]
	if stringField(last.Outcome, "status") != "unknown" {
		t.Fatalf("connector timeout outcome = %q, want unknown", stringField(last.Outcome, "status"))
	}
}

// P12-R04 legacy: an unstamped (pre-intent-keying) result receipt does not
// suppress evidence-based recovery of its intent.
func TestP12LegacyUnstampedResultDoesNotSuppressRecovery(t *testing.T) {
	w, _, rootPub := mcpTestWrapper(t, "", nil, nil)
	action := map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads", "stage": StageSideEffect,
		"account": "a1", "amount": 100, "currency": "USD", "nonce": "legacy-nonce",
	}
	intent, result, err := Act(w.ledger, w.config.Chain, action, w.config.Profile, rootPub, ActOptions{
		Signer: w.config.Signer, At: time.Now().UTC().Format(timeLayout),
	})
	if err != nil || result.Outcome != "valid" {
		t.Fatalf("intent Act = %v %+v", err, result)
	}
	if err := w.appendDownstreamResult(intent, "succeeded", "ok", true, false); err != nil {
		t.Fatal(err)
	}
	// Simulate a pre-stamp receipt: remove the intent linkage.
	last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	delete(last.Outcome, "intent_receipt_id")
	recovered, err := w.RecoverOrphanedIntents()
	if err != nil {
		t.Fatal(err)
	}
	if recovered != 1 {
		t.Fatalf("legacy recovery = %d, want 1 (evidence-based, unstamped result ignored)", recovered)
	}
	relast := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if stringField(relast.Outcome, "intent_receipt_id") != intent.ID {
		t.Fatalf("legacy recovery not keyed to intent: %v", relast.Outcome)
	}
}

// P12-R04/PQ: CN-E006 retry at Act re-enqueues the PQ leg under the final
// receipt id (no stale queued copy).
func TestP12ActRetryReenqueuesPQLeg(t *testing.T) {
	sinkDir := t.TempDir()
	queueDir := t.TempDir()
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	signer := w.config.Signer.(*DevSigner)
	// Another "process" appends first, so this wrapper's head is stale.
	other := &Ledger{SinkDir: sinkDir}
	blocker := p12SinkReceipt(t, signer, "blocker", stringsRepeatedZero, true)
	if err := other.Append(blocker); err != nil {
		t.Fatal(err)
	}
	cfg := w.config
	cfg.Ledger = &Ledger{SinkDir: sinkDir}
	cfg.PQAsync = true
	cfg.PQQueueDir = queueDir
	w2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Construction-time recovery already adopted the blocker; clear the
	// adoption by using a fresh stale view: build Act through w2 whose
	// in-memory head now includes blocker — instead simulate contention
	// by appending via other again after construction.
	blocker2 := p12SinkReceipt(t, signer, "blocker2", p12HeadHash(t, blocker), true)
	if err := other.Append(blocker2); err != nil {
		t.Fatal(err)
	}
	resp := w2.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("PQ async call after contention denied: %v", resp["error"])
	}
	var lastID string
	for _, r := range w2.ledger.Receipts {
		if stringField(r.Outcome, "status") == "allowed_pending" || stringField(r.Outcome, "status") == "pending_pq" {
			lastID = r.ID
		}
	}
	if lastID == "" {
		t.Fatal("no PQ-deferred intent receipt found")
	}
	entries, err := os.ReadDir(queueDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("queue entries = %d, want exactly 1 (no stale leg)", len(entries))
	}
	data, err := os.ReadFile(filepath.Join(queueDir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), lastID) {
		t.Fatalf("queued leg does not name final receipt %s: %s", lastID, entries[0].Name())
	}
}

type failOnceSigner struct {
	inner  Signer
	fails  int
	muSync chan struct{}
}

func (f *failOnceSigner) Sign(payload any) (Signature, error) {
	if f.fails > 0 {
		f.fails--
		return Signature{}, fmt.Errorf("transient signer failure")
	}
	return f.inner.Sign(payload)
}
func (f *failOnceSigner) SignRaw(data []byte) (string, error) { return f.inner.SignRaw(data) }
func (f *failOnceSigner) PublicKey(kid string) (string, error) {
	return f.inner.PublicKey(kid)
}
func (f *failOnceSigner) PublicKeys() map[string]string { return f.inner.PublicKeys() }
func (f *failOnceSigner) Kid() string                   { return f.inner.Kid() }

// P12-R09 denial path: transient signer failure still receipts the denial
// unsigned with signer_unavailable surfaced (never a signed receipt
// claiming signer unavailability).
func TestP12DenialTransientSignerFailureReceiptsUnsigned(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Ledger = &Ledger{}
	cfg.Signer = &failOnceSigner{inner: w.config.Signer, fails: 1}
	w2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resp := w2.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "no_such_tool", "arguments": map[string]any{}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatalf("unknown tool not denied: %v", resp)
	}
	last := w2.ledger.Receipts[len(w2.ledger.Receipts)-1]
	if last.Signature != nil {
		t.Fatal("transient-failure denial unexpectedly signed")
	}
	if last.Decision["signer_unavailable"] != true {
		t.Fatalf("signer_unavailable not surfaced: %v", last.Decision)
	}
	if last.SignatureAlg != "" {
		t.Fatalf("unsigned denial alg = %q, want cleared", last.SignatureAlg)
	}
}

// P12-R09 denial retry: signed conflict retries append-only and lands a
// clean signed receipt (no stale signer_unavailable residue).
func TestP12DenialRetryClearsResidue(t *testing.T) {
	sinkDir := t.TempDir()
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	signer := w.config.Signer.(*DevSigner)
	other := &Ledger{SinkDir: sinkDir}
	blocker := p12SinkReceipt(t, signer, "blocker", stringsRepeatedZero, true)
	if err := other.Append(blocker); err != nil {
		t.Fatal(err)
	}
	cfg := w.config
	cfg.Ledger = &Ledger{SinkDir: sinkDir}
	w2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Another writer advances the sink after construction: denial prev is stale.
	blocker2 := p12SinkReceipt(t, signer, "blocker2", p12HeadHash(t, blocker), true)
	if err := other.Append(blocker2); err != nil {
		t.Fatal(err)
	}
	resp := w2.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "no_such_tool", "arguments": map[string]any{}},
	})
	errResp := AsMap(resp["error"])
	if errResp == nil || stringField(AsMap(errResp["data"]), "receipt_id") == "" {
		t.Fatalf("denial after conflict unreceipted: %v", resp)
	}
	last := w2.ledger.Receipts[len(w2.ledger.Receipts)-1]
	if last.Signature == nil {
		t.Fatal("denial retry receipt unsigned")
	}
	if _, present := last.Decision["signer_unavailable"]; present {
		t.Fatalf("stale signer_unavailable on signed retry receipt: %v", last.Decision)
	}
	if last.SignatureAlg != "ES256" {
		t.Fatalf("retry receipt alg=%q, want ES256", last.SignatureAlg)
	}
}

// P12 §P12.3 wiring: gate replay claims route through
// MCPWrapperConfig.Consumption (counting store sees gate claims; second
// identical approved call is replay-denied, downstream hit once).
func TestP12GateUsesConsumptionStore(t *testing.T) {
	t.Setenv("P12_GATE_SECRET", "p12-gate-secret")
	issuer, issuerPub := newSigner(t, "p12_gate_issuer")
	agentSigner, _ := newSigner(t, "p12_gate_agent")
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
	var hits atomic.Int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wf := NewApprovalWorkflow()
	gateSigner, _ := newSigner(t, "p12_gate_signer")
	counting := &countingConsumptionStore{inner: LedgerConsumptionStore{Ledger: &Ledger{}}}
	profile := mcpTestProfile()
	profile.RequireApprovalForSideEffect = true
	w, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "do_x", Action: "x.do", System: "sys",
			ResourceType: "thing", ResourceIDField: "thing_id",
			AllowedArgs: []string{"thing_id", "amount", "currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, DownstreamURL: downstream.URL,
			DownstreamMethod: "POST", CredentialEnv: "P12_GATE_SECRET",
		}},
		Chain: []Delegation{delegation}, Profile: profile, RootKeyPEM: issuerPub,
		Signer: gateSigner, ApprovalWorkflow: wf, Consumption: counting,
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(extra map[string]any) map[string]any {
		args := map[string]any{"thing_id": "t1", "amount": 100, "currency": "USD"}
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
	reviewer, _ := newSigner(t, "p12_gate_reviewer")
	if _, err := wf.Review(reqID, true, reviewer, ""); err != nil {
		t.Fatal(err)
	}
	first := call(map[string]any{"approval_request_id": reqID})
	if AsMap(first["error"]) != nil {
		t.Fatalf("first approved gate call denied: %v", first["error"])
	}
	if counting.calls == 0 {
		t.Fatal("gate closure bypassed configured ConsumptionStore (zero claims)")
	}
	second := call(map[string]any{"approval_request_id": reqID})
	if AsMap(second["error"]) == nil {
		t.Fatal("replayed approved gate call executed")
	}
	if hits.Load() != 1 {
		t.Fatalf("downstream hits=%d, want exactly 1", hits.Load())
	}
}

// P12 §P12.3: one shared ConsumptionStore across entrypoints — a claim
// burned through the gate denies the same approval via direct Act.
func TestP12CrossEntrypointSameStoreReplay(t *testing.T) {
	t.Setenv("P12_X_SECRET", "p12-x-secret")
	issuer, issuerPub := newSigner(t, "p12_x_issuer")
	agentSigner, _ := newSigner(t, "p12_x_agent")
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
	var hits atomic.Int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	wf := NewApprovalWorkflow()
	gateSigner, _ := newSigner(t, "p12_x_signer")
	shared := LedgerConsumptionStore{Ledger: &Ledger{}}
	profile := mcpTestProfile()
	profile.RequireApprovalForSideEffect = true
	w, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "do_x", Action: "x.do", System: "sys",
			ResourceType: "thing", ResourceIDField: "thing_id",
			AllowedArgs: []string{"thing_id", "amount", "currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, DownstreamURL: downstream.URL,
			DownstreamMethod: "POST", CredentialEnv: "P12_X_SECRET",
		}},
		Chain: []Delegation{delegation}, Profile: profile, RootKeyPEM: issuerPub,
		Signer: gateSigner, ApprovalWorkflow: wf, Consumption: shared,
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func() map[string]any {
		return w.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "do_x", "arguments": map[string]any{
				"thing_id": "t1", "amount": 100, "currency": "USD"}},
		})
	}
	resp := call()
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request: %v", resp)
	}
	reviewer, _ := newSigner(t, "p12_x_reviewer")
	approved, err := wf.Review(reqID, true, reviewer, "")
	if err != nil {
		t.Fatal(err)
	}
	// Gate executes with approval (burns replay keys in the shared store).
	args := map[string]any{"thing_id": "t1", "amount": 100, "currency": "USD", "approval_request_id": reqID}
	gateResp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "do_x", "arguments": args},
	})
	if AsMap(gateResp["error"]) != nil {
		t.Fatalf("gate approved call denied: %v", gateResp["error"])
	}
	if hits.Load() != 1 {
		t.Fatalf("downstream hits=%d want 1", hits.Load())
	}
	// Direct Act with the same approval + same store: replay denied closed.
	// Reconstruct the gate-decided action from the intent receipt so the
	// envelope digest matches the approval binding exactly.
	var intent *Receipt
	for _, r := range w.ledger.Receipts {
		if stringField(r.Outcome, "status") == "allowed_pending" {
			intent = r
		}
	}
	if intent == nil {
		t.Fatal("no intent receipt to reconstruct action from")
	}
	res := intent.Resource
	action := map[string]any{
		"action": intent.Action, "system": res["system"], "stage": res["stage"],
		"nonce": res["nonce"], "resource_type": res["type"], "resource_id": res["id"],
		"actor": res["actor"], "delegation_id": res["delegation_id"],
		"policy_digest": res["policy_digest"], "tool_schema_digest": res["tool_schema_digest"],
		"tool_manifest_digest": res["tool_manifest_digest"], "provenance": res["provenance"],
	}
	for k, v := range AsMap(res["attributes"]) {
		action[k] = v
	}
	// Recover the nonce the gate action used is unnecessary: the replay
	// key is id|nonce from the approval; direct Act claims via the same
	// shared store and must be denied.
	_, result, err := Act(&Ledger{}, []Delegation{delegation}, action, profile, issuerPub, ActOptions{
		Signer: gateSigner, Approval: approved.Approval, Consumption: shared,
		At: time.Now().UTC().Format(timeLayout),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome == "valid" {
		t.Fatal("cross-entrypoint replay allowed via direct Act (split-brain)")
	}
	if result.ReasonCode != ReasonReplayRejected && !strings.Contains(result.Reason, "replay") {
		t.Fatalf("cross-entrypoint denial reason = %q code=%q, want replay attribution (not envelope mismatch)", result.Reason, result.ReasonCode)
	}
}
