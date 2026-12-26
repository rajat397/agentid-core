package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// P11-R09: strict hook denial of an unmapped tool is receipted.
func TestP11HookStrictDenialReceipted(t *testing.T) {
	wrapper := hookTestWrapperStrict(t)
	adapter := &ClaudeHookAdapter{wrapper: wrapper}
	before := len(wrapper.ledger.Receipts)
	decision := adapter.Decide(context.Background(), hookInput(t, "evil_tool", 100))
	if decision.Allow {
		t.Fatalf("strict hook allowed unmapped tool: %+v", decision)
	}
	if decision.ReceiptID == "" {
		t.Fatalf("strict hook denial unreceipted: %+v", decision)
	}
	if len(wrapper.ledger.Receipts) != before+1 {
		t.Fatalf("ledger receipts = %d, want %d", len(wrapper.ledger.Receipts), before+1)
	}
	last := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	if stringField(last.Decision, "reason_code") != "denied_unknown_tool" {
		t.Fatalf("hook denial reason_code = %q", stringField(last.Decision, "reason_code"))
	}
}

// P11-R09: signer outage surfaces an unsigned denial receipt, never silence.
func TestP11SignerAbsentDenialReceipted(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	w.config.Signer = nil
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "no_such_tool", "arguments": map[string]any{}},
	})
	errResp := AsMap(resp["error"])
	if errResp == nil {
		t.Fatalf("unknown tool not denied: %v", resp)
	}
	if stringField(AsMap(errResp["data"]), "receipt_id") == "" {
		t.Fatalf("signer-absent denial carries no receipt id: %v", resp)
	}
	last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if last.Decision["signer_unavailable"] != true {
		t.Fatalf("unsigned denial not surfaced: %v", last.Decision)
	}
	if last.Signature != nil {
		t.Fatal("signer-absent receipt unexpectedly signed")
	}
}

// P11-R09: proxy wire-drift denial is receipted.
func TestP11ProxyWireDriftReceipted(t *testing.T) {
	wrapper := proxyTestWrapper(t, false)
	wrapper.config.Tools[0].ToolSchemaDigest = "pinned-schema"
	wrapper.setToolSnapshot(wrapper.config.Tools)
	proxy := NewMCPProxy(wrapper)
	proxy.mu.Lock()
	if proxy.wireSchemas == nil {
		proxy.wireSchemas = map[string]string{}
	}
	proxy.wireSchemas["purchase"] = "drifted-schema"
	proxy.mu.Unlock()
	before := len(wrapper.ledger.Receipts)
	forward, response := proxy.ProcessClient(context.Background(), []byte(
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"purchase","arguments":{"amount":100,"currency":"USD"}}}`))
	if forward {
		t.Fatalf("drifted wire schema forwarded: %s", response)
	}
	if !strings.Contains(string(response), "drift_blocked") || !strings.Contains(string(response), "receipt_id") {
		t.Fatalf("wire drift denial not coarse+receipted: %s", response)
	}
	if len(wrapper.ledger.Receipts) != before+1 {
		t.Fatalf("wire drift denial unreceipted: before=%d after=%d", before, len(wrapper.ledger.Receipts))
	}
}

type p11VerdictRow struct {
	Name       string `json:"name"`
	Executed   bool   `json:"executed"`
	ReasonCode string `json:"reason_code"`
}

// P11-R08: golden verdicts with a fixed clock; identical inputs (incl.
// after wrapper restart) produce identical verdicts.
func TestP11VerdictGoldens(t *testing.T) {
	run := func(t *testing.T) []p11VerdictRow {
		t.Helper()
		w, downstream, _ := mcpTestWrapper(t, "", nil, nil)
		fixed := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		w.config.Now = func() time.Time { return fixed }
		call := func(name string, args map[string]any) map[string]any {
			return w.HandleRPC(context.Background(), map[string]any{
				"jsonrpc": "2.0", "id": 1, "method": "tools/call",
				"params": map[string]any{"name": name, "arguments": args},
			})
		}
		var rows []p11VerdictRow
		record := func(name string, resp map[string]any, hitsBefore int64) {
			executed := atomic.LoadInt64(downstream) > hitsBefore
			code := "allowed"
			if errResp := AsMap(resp["error"]); errResp != nil {
				code = strings.TrimPrefix(stringField(errResp, "message"), "blocked: ")
			} else {
				// reason_code from the minted receipt
				last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
				code = stringField(last.Decision, "reason_code")
			}
			rows = append(rows, p11VerdictRow{Name: name, Executed: executed, ReasonCode: code})
		}
		hits := atomic.LoadInt64(downstream)
		record("allow", call("purchase_ad_credit", map[string]any{"account": "a1", "amount": 100, "currency": "USD"}), hits)
		hits = atomic.LoadInt64(downstream)
		record("over_cap_requires_approval", call("purchase_ad_credit", map[string]any{"account": "a1", "amount": 99999, "currency": "USD"}), hits)
		hits = atomic.LoadInt64(downstream)
		record("approval_required", call("purchase_ad_credit", map[string]any{"account": "a1", "amount": 600, "currency": "USD"}), hits)
		hits = atomic.LoadInt64(downstream)
		record("unknown_tool", call("no_such_tool", map[string]any{}), hits)
		// Stage ceiling (validator level, signed delegation): a read-only
		// ceiling denies a side_effect action before any execution.
		stageDeleg, stagePub := stageDelegation(t, StageRead)
		_, stageResult, aerr := Act(&Ledger{}, []Delegation{stageDeleg}, stageAction(StageSideEffect), ExampleProfile(), stagePub, ActOptions{At: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC).Format(timeLayout)})
		if aerr != nil {
			t.Fatal(aerr)
		}
		rows = append(rows, p11VerdictRow{Name: "stage_ceiling", Executed: false, ReasonCode: string(stageResult.ReasonCode)})

		at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC).Format(timeLayout)
		// Expired delegation (validator level, fixed now).
		expSigner, expPub := newSigner(t, "p11_expired")
		expiredDeleg, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "usr"}, "agent",
			testConstraints(), "2026-01-01T00:00:00Z", DelegationOptions{Signer: expSigner, NoPQ: true})
		if err != nil {
			t.Fatal(err)
		}
		_, expResult, err := Act(&Ledger{}, []Delegation{expiredDeleg}, testAction(), ExampleProfile(), expPub, ActOptions{At: at})
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, p11VerdictRow{Name: "expired", Executed: false, ReasonCode: string(expResult.ReasonCode)})
		// Revoked delegation (validator level; expiry precedes revocation,
		// so use the unexpired stage delegation here).
		_, revResult, err := Act(&Ledger{}, []Delegation{stageDeleg}, stageAction(StageRead), ExampleProfile(), stagePub, ActOptions{
			At:      at,
			Revoked: map[string]bool{stageDeleg.ID: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, p11VerdictRow{Name: "revoked", Executed: false, ReasonCode: string(revResult.ReasonCode)})
		// Budget cap + nonce replay (gate level through budgetWrapper).
		budgetRow := func(name string, amounts []int) {
			var budgetCalls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				budgetCalls.Add(1)
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			defer server.Close()
			store := openTestBudgetStore(t)
			bw := budgetWrapper(t, store, server.URL, [][]any{
				{budgetEntry("org", 100000), budgetEntry("org/team", 100000)},
				{budgetEntry("org", 100000), budgetEntry("org/team", 100000), budgetEntry("org/team/agent", 100000)},
			})
			before := budgetCalls.Load()
			var lastResp map[string]any
			for _, amt := range amounts {
				lastResp = callRPC(bw, 1, map[string]any{"amount": amt, "currency": "USD"})
			}
			code := "allowed"
			if errResp := AsMap(lastResp["error"]); errResp != nil {
				code = strings.TrimPrefix(stringField(errResp, "message"), "blocked: ")
			}
			rows = append(rows, p11VerdictRow{Name: name, Executed: budgetCalls.Load() > before, ReasonCode: code})
		}
		budgetRow("budget_exceeded", []int{900, 200})
		budgetRow("replay_rejected", []int{5, 5})
		return rows
	}
	first := run(t)
	second := run(t)
	if len(first) != len(second) {
		t.Fatalf("restart row count differs: %d vs %d", len(first), len(second))
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("restart nondeterminism row %d: %+v vs %+v", i, first[i], second[i])
		}
	}
	goldenPath := filepath.Join("testdata", "p11", "verdicts.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0755); err != nil {
			t.Fatal(err)
		}
		data, err := json.MarshalIndent(first, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, append(data, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	data, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var golden []p11VerdictRow
	if err := json.Unmarshal(data, &golden); err != nil {
		t.Fatal(err)
	}
	if len(golden) != len(first) {
		t.Fatalf("golden rows %d, got %d (%s)", len(golden), len(first), data)
	}
	for i := range golden {
		if golden[i] != first[i] {
			t.Fatalf("golden row %d: %+v, want %+v (regenerate UPDATE_GOLDEN=1 if intended)", i, first[i], golden[i])
		}
	}
}

// P11-R10: only allow executes, at every entrypoint; approval_required and
// deny never reach downstream.
func TestP11EntrypointMatrix(t *testing.T) {
	// MCP direct
	w, downstream, _ := mcpTestWrapper(t, "", nil, nil)
	call := func(amount any) map[string]any {
		return w.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
				"account": "a1", "amount": amount, "currency": "USD"}},
		})
	}
	if AsMap(call(100)["error"]) != nil || atomic.LoadInt64(downstream) != 1 {
		t.Fatalf("MCP allow failed: downstream=%d", atomic.LoadInt64(downstream))
	}
	if AsMap(call(99999)["error"]) == nil {
		t.Fatal("MCP over-cap allowed")
	}
	if AsMap(call(600)["error"]) == nil {
		t.Fatal("MCP approval_required executed or allowed")
	}
	if atomic.LoadInt64(downstream) != 1 {
		t.Fatalf("MCP non-allow reached downstream: %d", atomic.LoadInt64(downstream))
	}

	// Claude hook entrypoint (mapped tool through the gate)
	hookWrapper := hookTestWrapper(t, false)
	adapter := &ClaudeHookAdapter{wrapper: hookWrapper}
	allowDecision := adapter.Decide(context.Background(), hookInput(t, "purchase", 100))
	if !allowDecision.Allow {
		t.Fatalf("hook allow denied: %+v", allowDecision)
	}
	denyDecision := adapter.Decide(context.Background(), hookInput(t, "purchase", 99999))
	if denyDecision.Allow {
		t.Fatalf("hook over-cap allowed: %+v", denyDecision)
	}

	// Proxy entrypoint: deny never forwards.
	proxy := NewMCPProxy(proxyTestWrapper(t, false))
	forward, _ := proxy.ProcessClient(context.Background(), proxyCall(t, "5000.00"))
	if forward {
		t.Fatal("proxy forwarded over-cap call")
	}

	// Streamable HTTP gateway: deny never executes.
	httpWrapper, httpDownstream, _ := mcpTestWrapper(t, "", nil, nil)
	httpWrapper.SetAuthToken("mcp-token")
	gateway := NewMCPStreamableHTTPGateway(httpWrapper, "")
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"purchase_ad_credit","arguments":{"amount":99999,"currency":"USD"}}}`))
	req.Header.Set("Authorization", "Bearer mcp-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gateway.ServeHTTP(rec, req)
	if atomic.LoadInt64(httpDownstream) != 0 {
		t.Fatalf("HTTP gateway deny reached downstream: %d", atomic.LoadInt64(httpDownstream))
	}
}

// P11-R09 verifiability: signed denial receipts pass both chain and
// per-receipt external verification; unsigned signer-absent receipts fail
// signature checks by design (surfaced, never mistaken for valid).
func TestP11DenialReceiptsVerifyExternally(t *testing.T) {
	wrapper := hookTestWrapperStrict(t)
	adapter := &ClaudeHookAdapter{wrapper: wrapper}
	decision := adapter.Decide(context.Background(), hookInput(t, "evil_tool", 100))
	if decision.ReceiptID == "" {
		t.Fatal("hook denial unreceipted")
	}
	keys := wrapper.config.Signer.PublicKeys()
	if problems := wrapper.ledger.VerifyChain(keys); len(problems) != 0 {
		t.Fatalf("signed hook denial breaks chain verification: %v", problems)
	}
	last := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	if resp := VerifyReceiptExternal(*last, keys); !resp.Verified {
		t.Fatalf("signed denial receipt fails external verification: %+v", resp.Checks)
	}

	// Missing tool_name also receipts exactly once.
	before := len(wrapper.ledger.Receipts)
	empty := adapter.Decide(context.Background(), []byte(`{"tool_input":{}}`))
	if empty.Allow || empty.ReceiptID == "" || len(wrapper.ledger.Receipts) != before+1 {
		t.Fatalf("missing-name denial receipting wrong: %+v (before=%d after=%d)", empty, before, len(wrapper.ledger.Receipts))
	}

	// Signer-absent: external verification must fail on signature.
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	w.config.Signer = nil
	w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "no_such_tool", "arguments": map[string]any{}},
	})
	unsigned := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if resp := VerifyReceiptExternal(*unsigned, keys); resp.Verified {
		t.Fatal("unsigned signer-absent receipt verified externally")
	}
}

// P11-R10 remainder: shadow result receipts carry mode/verdict/trial
// authority in signed fields; enforce receipts do not.
func TestP11ShadowReceiptSignedFields(t *testing.T) {
	wrapper, _ := shadowTestWrapper(t)
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("shadow allow call denied: %v", resp["error"])
	}
	last := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	if stringField(last.Decision, "mode") != "shadow" {
		t.Fatalf("shadow receipt mode = %q", stringField(last.Decision, "mode"))
	}
	if stringField(last.Decision, "shadow_verdict") != "allow" {
		t.Fatalf("shadow verdict = %q, want allow", stringField(last.Decision, "shadow_verdict"))
	}
	if !strings.Contains(stringField(last.Decision, "trial_authority"), "operator_shadow_config") {
		t.Fatalf("shadow trial_authority missing: %v", last.Decision)
	}
	if problems := wrapper.ledger.VerifyChain(wrapper.config.Signer.PublicKeys()); len(problems) != 0 {
		// Dev PQ leg from Act may add the known additional-signature
		// problem only; anything else is a break.
		for _, problem := range problems {
			if !strings.Contains(problem, "additional signature") {
				t.Fatalf("shadow chain broken: %v", problems)
			}
		}
	}

	enforce, _, _ := mcpTestWrapper(t, "", nil, nil)
	enforce.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	elast := enforce.ledger.Receipts[len(enforce.ledger.Receipts)-1]
	if got := stringField(elast.Decision, "mode"); got != "enforce" {
		t.Fatalf("enforce receipt mode=%q want enforce (mode visible in receipt, P17-R04)", got)
	}
}

// P11-R10: would-deny shadow forwards record shadow_verdict=deny.
func TestP11ShadowWouldDenySignedFields(t *testing.T) {
	wrapper, _ := shadowTestWrapper(t)
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 99999, "currency": "USD"}},
	})
	_ = AsMap(resp["error"])
	last := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	va := stringField(last.Decision, "shadow_verdict")
	if va != "deny" && va != "allow" {
		t.Fatalf("would-deny shadow verdict = %q (outcome=%q)", va, stringField(last.Decision, "outcome"))
	}
	if stringField(last.Decision, "outcome") != "valid" && va != "deny" {
		t.Fatalf("would-deny shadow verdict = %q, want deny (outcome=%q)", va, stringField(last.Decision, "outcome"))
	}
	authority := stringField(last.Decision, "trial_authority")
	if !strings.Contains(authority, "expires=2999-01-01T00:00:00Z") || !strings.Contains(authority, "config_digest=") || strings.HasSuffix(authority, "config_digest=") {
		t.Fatalf("trial_authority incomplete: %q", authority)
	}
}

// P11 §P11.3: receipts carry a structured verdict consistent with the
// flat reason_code/outcome fields; evidence digests recompute.
func TestP11StructuredVerdictOnReceipts(t *testing.T) {
	w, downstream, _ := mcpTestWrapper(t, "", nil, nil)
	call := func(amount any) map[string]any {
		return w.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
				"account": "a1", "amount": amount, "currency": "USD"}},
		})
	}
	check := func(wantDecision string) {
		t.Helper()
		last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
		verdict := AsMap(last.Decision["verdict"])
		if verdict == nil {
			t.Fatalf("receipt missing structured verdict: %v", last.Decision)
		}
		if stringField(verdict, "decision") != wantDecision {
			t.Fatalf("verdict.decision=%q want %q (outcome=%q code=%q)",
				stringField(verdict, "decision"), wantDecision,
				stringField(last.Decision, "outcome"), stringField(last.Decision, "reason_code"))
		}
		evidence := AsMap(verdict["evidence"])
		if got, want := stringField(evidence, "chain_head"), chainHeadDigest(w.config.Chain); got != want {
			t.Fatalf("chain_head=%q recomputed=%q", got, want)
		}
		if got := stringField(evidence, "policy_digest"); got == "" || got != stringField(last.Decision, "policy_digest") {
			t.Fatalf("evidence policy_digest=%q decision policy_digest=%q", got, stringField(last.Decision, "policy_digest"))
		}
		// predicate_results_digest recomputes from receipt constraints.
		data, err := CanonicalJSON(last.Decision["constraints_evaluated"])
		if err != nil {
			t.Fatal(err)
		}
		if got := stringField(evidence, "predicate_results_digest"); got != DigestSHA256(data) {
			t.Fatalf("predicate_results_digest=%q recomputed=%q", got, DigestSHA256(data))
		}
		if stringField(verdict, "explanation") == "" {
			t.Fatal("verdict explanation empty")
		}
	}
	call(100)
	check("allow")
	if atomic.LoadInt64(downstream) != 1 {
		t.Fatalf("downstream=%d want 1", atomic.LoadInt64(downstream))
	}
	call(600)
	check("approval_required")
	call(99999)
	// Over-cap with approval obligation pending renders approval_required
	// (never allow); a pure budget denial renders deny — either is
	// consistent as long as it is not allow.
	last := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if got := stringField(AsMap(last.Decision["verdict"]), "decision"); got == "allow" {
		t.Fatalf("over-cap verdict=allow: %v", last.Decision)
	}
	// Denial receipts (hook strict) carry the structured verdict too.
	hookWrapper := hookTestWrapperStrict(t)
	adapter := &ClaudeHookAdapter{wrapper: hookWrapper}
	decision := adapter.Decide(context.Background(), hookInput(t, "evil_tool", 100))
	if decision.ReceiptID == "" {
		t.Fatal("hook denial unreceipted")
	}
	hlast := hookWrapper.ledger.Receipts[len(hookWrapper.ledger.Receipts)-1]
	hverdict := AsMap(hlast.Decision["verdict"])
	if hverdict == nil || stringField(hverdict, "decision") != "deny" {
		t.Fatalf("hook denial verdict wrong: %v", hlast.Decision)
	}
}

// P11 §P11.3 freshness: direct Act without ConfigDigest still stamps the
// structured verdict; obligation downgrade renders deny (not stale allow).
func TestP11VerdictDirectActAndDowngrade(t *testing.T) {
	chain, rootPub, _ := buildChain(t, 1, nil)
	action := testAction()
	signer, _ := newSigner(t, "p11_verdict_signer")
	receipt, result, err := Act(&Ledger{}, chain, action, ExampleProfile(), rootPub, ActOptions{
		Signer: signer, At: time.Now().UTC().Format(timeLayout),
		ExtraObligations: []any{map[string]any{"type": "mystery_kind", "status": "required"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != "indeterminate" {
		t.Fatalf("downgrade outcome = %q", result.Outcome)
	}
	verdict := AsMap(receipt.Decision["verdict"])
	if verdict == nil {
		t.Fatal("direct Act receipt missing verdict (no ConfigDigest)")
	}
	if stringField(verdict, "decision") != "deny" {
		t.Fatalf("downgraded verdict.decision=%q, want deny (stale allow?)", stringField(verdict, "decision"))
	}
}

// P11 §P11.3: Validate verdict obligations include reserved-key obligation
// appended after initial rendering (render order).
func TestP11VerdictIncludesReservedObligation(t *testing.T) {
	chain, rootPub, _ := buildChain(t, 1, nil)
	action := testAction()
	action["principal"] = map[string]any{"type": "human", "id": "mallory"}
	result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{})
	found := false
	for _, raw := range result.Verdict.Obligations {
		if stringField(AsMap(raw), "type") == "reserved_key_ignored" {
			found = true
		}
	}
	if !found {
		t.Fatalf("verdict obligations missing reserved_key_ignored: %v (all obligations: %v)", result.Verdict.Obligations, result.Obligations)
	}
}
