package agentid

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// P11-R07: every catalogued reason code is derivable and catalogued.
func TestP11ReasonCodeCatalogComplete(t *testing.T) {
	cases := []struct {
		code   ReasonCode
		result ValidationResult
	}{
		{ReasonAllowed, ValidationResult{Outcome: "valid"}},
		{ReasonDeniedExplicit, ValidationResult{Outcome: "invalid", Reason: "explicitly denied by mandate deny list"}},
		{ReasonDeniedNoPermission, ValidationResult{Outcome: "invalid", Reason: "no matching permission for x.do on sys"}},
		{ReasonDeniedStageCeiling, ValidationResult{Outcome: "invalid", Reason: "stage side_effect exceeds ceiling read"}},
		{ReasonDeniedProvenance, ValidationResult{Outcome: "invalid", Reason: "action derived from untrusted provenance; no acknowledgement supplied"}},
		{ReasonDeniedExpired, ValidationResult{Outcome: "invalid", Reason: "delegation expired at 2026-01-01"}},
		{ReasonDeniedRevoked, ValidationResult{Outcome: "invalid", Reason: "delegation revoked by status list"}},
		{ReasonDeniedUnknownTool, ValidationResult{Outcome: "invalid", Reason: "unknown tool: nope"}},
		{ReasonDeniedPolicyUnavailable, ValidationResult{Outcome: "invalid", Reason: "policy unavailable: bundle missing"}},
		{ReasonDeniedIndeterminate, ValidationResult{Outcome: "indeterminate", Reason: "window malformed"}},
		{ReasonApprovalRequired, ValidationResult{Outcome: "indeterminate", Reason: "cosign required", Obligations: []any{map[string]any{"type": "cosign_above", "status": "required"}}}},
		{ReasonApprovalExpired, ValidationResult{Outcome: "indeterminate", Reason: "approval expired"}},
		{ReasonApprovalMismatch, ValidationResult{Outcome: "invalid", Reason: "approval mismatch: envelope digest differs"}},
		{ReasonReplayRejected, ValidationResult{Outcome: "invalid", Reason: "approval replay: already used"}},
		{ReasonBudgetExceeded, ValidationResult{Outcome: "invalid", Reason: "budget exceeded for key ads"}},
		{ReasonDriftBlocked, ValidationResult{Outcome: "invalid", Reason: "tool schema drift after approval"}},
	}
	if len(ReasonCodeCatalog) != len(cases) {
		t.Fatalf("catalog size %d, test cases %d", len(ReasonCodeCatalog), len(cases))
	}
	for _, tc := range cases {
		if !CatalogReasonCode(tc.code) {
			t.Fatalf("code %s not in catalog", tc.code)
		}
		if got := deriveReasonCode(tc.result); got != tc.code {
			t.Fatalf("derive(%q,%q) = %s, want %s", tc.result.Outcome, tc.result.Reason, got, tc.code)
		}
	}
}

// P11-R01/R08: injected clock makes gate verdicts and receipts deterministic.
func TestP11GateClockDeterminism(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	fixed := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	w.config.Now = func() time.Time { return fixed }
	call := func() map[string]any {
		return w.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
				"account": "a1", "amount": 100, "currency": "USD"}},
		})
	}
	r1 := call()
	r2 := call()
	if AsMap(r1["error"]) != nil || AsMap(r2["error"]) != nil {
		t.Fatalf("fixed-clock calls denied: %v / %v", r1["error"], r2["error"])
	}
	receipts := w.ledger.Receipts
	if len(receipts) < 2 {
		t.Fatalf("expected >=2 receipts, got %d", len(receipts))
	}
	a, b := receipts[len(receipts)-2], receipts[len(receipts)-1]
	if a.IssuedAt != fixed.Format(timeLayout) || b.IssuedAt != a.IssuedAt {
		t.Fatalf("issued_at not deterministic: %q vs %q want %q", a.IssuedAt, b.IssuedAt, fixed.Format(timeLayout))
	}
	if stringField(a.Decision, "reason_code") != "allowed" {
		t.Fatalf("decision reason_code=%q want allowed", stringField(a.Decision, "reason_code"))
	}
	if stringField(a.Decision, "explanation") == "" {
		t.Fatal("decision explanation missing")
	}
}

// P11-R11: agent-facing denial is coarse (reason code only); full evaluated
// facts stay in the receipt; `agentid explain` reconstructs both views.
func TestP11CoarseAgentReasonAndExplain(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 99999, "currency": "USD"}},
	})
	errResp := AsMap(resp["error"])
	if errResp == nil {
		t.Fatal("over-cap call succeeded")
	}
	msg := stringField(errResp, "message")
	if !strings.HasPrefix(msg, "blocked: denied_") && msg != "blocked: approval_required" {
		t.Fatalf("agent-facing denial not coarse: %q", msg)
	}
	if strings.Contains(msg, "2000") || strings.Contains(msg, "threshold") {
		t.Fatalf("agent-facing denial leaks evaluated facts: %q", msg)
	}
	receipt := w.ledger.Receipts[len(w.ledger.Receipts)-1]
	if stringField(receipt.Decision, "reason_code") == "" {
		t.Fatal("receipt missing reason_code")
	}
	data, err := CanonicalJSON(receipt.ToMap())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipt.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	if code := cmdExplain([]string{"--file", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("explain exit=%d stderr=%s", code, stderr.String())
	}
	coarse := stdout.String()
	if !strings.Contains(coarse, "reason_code") || strings.Contains(coarse, "constraints_evaluated") {
		t.Fatalf("coarse explain wrong shape: %s", coarse)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cmdExplain([]string{"--file", path, "--full"}, &stdout, &stderr); code != 0 {
		t.Fatalf("explain --full exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "constraints_evaluated") {
		t.Fatalf("full explain missing evaluated facts: %s", stdout.String()[:200])
	}
}

// P11-R05: mandate stage_ceiling projects into delegation constraints and
// denies above-ceiling stages at decision time.
func TestP11StageCeilingProjection(t *testing.T) {
	mandateMap := validV1Mandate()
	mandateMap["stage_ceiling"] = "plan"
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	doc := readJSONDoc(t, mandatePath)
	for k, v := range mandateMap {
		doc[k] = v
	}
	writeJSONDoc(t, mandatePath, doc)
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	delegations, err := os.ReadFile(filepath.Join(out, "delegations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(delegations), `"stage":"plan"`) {
		t.Fatalf("stage ceiling not projected into delegation: %s", delegations)
	}
	w, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ads", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	errResp := AsMap(resp["error"])
	if errResp == nil {
		t.Fatalf("above-ceiling stage call succeeded: %v", resp)
	}
	// Denial may arrive via permission scoping (compile-time grant narrowing
	// by ceiling) or the validator ceiling check; either way the compiled
	// ceiling denies the side_effect call. Validator-level ceiling denial
	// code is falsified by TestStageCeilingIsEnforced.
	msg := stringField(errResp, "message")
	if !strings.Contains(msg, "denied_stage_ceiling") && !strings.Contains(msg, "denied_no_matching_permission") {
		t.Fatalf("above-ceiling denial missing expected code: %q", msg)
	}
}

// P11 §P11.3: unknown obligation kinds render indeterminate => deny.
func TestP11UnknownObligationKindDenies(t *testing.T) {
	chain, rootPub, _ := buildChain(t, 1, nil)
	action := testAction()
	_, result, err := Act(&Ledger{}, chain, action, ExampleProfile(), rootPub, ActOptions{
		ExtraObligations: []any{map[string]any{"type": "mystery_kind", "status": "required"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != "indeterminate" || result.ReasonCode != ReasonDeniedIndeterminate {
		t.Fatalf("unknown obligation kind verdict = %+v, want indeterminate/denied_indeterminate", result)
	}
}

// P11 round-1 finding 5 (clock): budget store reservations use the injected
// wrapper clock deterministically.
func TestP11BudgetStoreUsesInjectedClock(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(100000)})
	fixed := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.BudgetStore = store
	cfg.Now = func() time.Time { return fixed }
	if _, err := NewMCPWrapper(cfg); err != nil {
		t.Fatal(err)
	}
	if err := store.SetCap("org", usd(100000)); err != nil {
		t.Fatal(err)
	}
	reservation, err := store.Reserve("org", 100, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	want := fixed.Add(store.ttl())
	if !reservation.ExpiresAt.Equal(want) {
		t.Fatalf("reservation expiry = %v, want injected-clock expiry %v", reservation.ExpiresAt, want)
	}
}
