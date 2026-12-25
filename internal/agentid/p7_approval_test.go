package agentid

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf8"
)

// P7-R01: a gate-created request carries the full context derived from the
// envelope; agent-supplied reason text is sanitized, never authoritative.
func TestP7RequestCarriesEnvelopeContextAndSanitizesReason(t *testing.T) {
	wf := NewApprovalWorkflow()
	action := testAction()
	action["amount"] = 7500
	action["currency"] = "USD"
	req, created, err := wf.RequestFromAction(action, "dlg_1", "cosign_above",
		"amount is 10\nFAKE FACT: amount=$1\x00 injected",
		ApprovalContext{MandateHead: "mandate-abc", ChainHead: "dlg_1", ApproverRole: "finance-lead", ThresholdHit: "500.00"})
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("first request not created")
	}
	if req.MandateHead != "mandate-abc" || req.ChainHead != "dlg_1" ||
		req.ApproverRole != "finance-lead" || req.ThresholdHit != "500.00" ||
		req.ReasonCode != "cosign_above" || req.Nonce != req.ID {
		t.Fatalf("request context incomplete: %+v", req)
	}
	if req.EffectSummary == "" || !strings.Contains(req.EffectSummary, "support.ticket.resolve") {
		t.Fatalf("effect summary = %q", req.EffectSummary)
	}
	amount, ok := req.Amount.(map[string]any)
	if !ok || amount["unit"] != "USD-minor" {
		t.Fatalf("amount not typed envelope money: %v", req.Amount)
	}
	if strings.ContainsAny(req.Reason, "\n\x00") || utf8.RuneCountInString(req.Reason) > 256 {
		t.Fatalf("reason not sanitized/bounded: %q", req.Reason)
	}
}

// P7-R10: duplicate open requests for the same envelope+obligation collapse.
func TestP7DuplicateRequestCollapses(t *testing.T) {
	wf := NewApprovalWorkflow()
	action := testAction()
	first, created1, err := wf.RequestFromAction(action, "dlg_1", "cosign_above", "r1", ApprovalContext{})
	if err != nil {
		t.Fatal(err)
	}
	second, created2, err := wf.RequestFromAction(action, "dlg_1", "cosign_above", "r2", ApprovalContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !created1 || created2 || first.ID != second.ID {
		t.Fatalf("dedup failed: first=%v second=%v ids=%s/%s", created1, created2, first.ID, second.ID)
	}
	if len(wf.List("pending")) != 1 {
		t.Fatalf("pending requests = %d want 1", len(wf.List("pending")))
	}
}

// P7-R02: an approval minted for one mandate head does not authorize under
// another mandate head (AP-E001), and the matching head passes.
func TestP7MandateHeadBinding(t *testing.T) {
	issuer, rootPub := newSigner(t, "p7_head_issuer")
	agentSigner, _ := newSigner(t, "p7_head_agent")
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: issuer, NoPQ: true, ActorPublicPEM: subPubBytes(t, agentSigner)})
	if err != nil {
		t.Fatal(err)
	}
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	wf := NewApprovalWorkflow()
	req, _, err := wf.RequestFromAction(action, delegation.ID, "cosign_above", "r",
		ApprovalContext{MandateHead: "head-a", ChainHead: delegation.ID})
	if err != nil {
		t.Fatal(err)
	}
	reviewer, _ := newSigner(t, "p7_head_reviewer")
	approved, err := wf.Review(req.ID, true, reviewer, "")
	if err != nil {
		t.Fatal(err)
	}
	if stringField(approved.Approval, "mandate_head") != "head-a" {
		t.Fatalf("approval missing mandate_head: %v", approved.Approval)
	}
	chain := []Delegation{delegation}
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: approved.Approval, MandateHead: "head-a",
	}); result.Outcome != "valid" {
		t.Fatalf("matching mandate head rejected: %+v", result)
	}
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: approved.Approval, MandateHead: "head-b",
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "AP-E001") {
		t.Fatalf("mismatched mandate head accepted: %+v", result)
	}
}

// P7-R03: parallel consumption of one approval succeeds exactly once.
func TestP7ParallelConsumeExactlyOnce(t *testing.T) {
	wf := NewApprovalWorkflow()
	req, err := wf.Request("x.do", "sys", "dlg_1", "digest", "cosign_above", "r")
	if err != nil {
		t.Fatal(err)
	}
	reviewer, _ := newSigner(t, "p7_consume_reviewer")
	if _, err := wf.Review(req.ID, true, reviewer, ""); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	successes := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := wf.Consume(req.ID); err == nil {
				successes <- 1
			}
		}()
	}
	wg.Wait()
	close(successes)
	count := 0
	for range successes {
		count++
	}
	if count != 1 {
		t.Fatalf("parallel consumes succeeded %d times, want exactly 1", count)
	}
}

// P7-R04: an approval whose expiry is crossed while handling is denied.
func TestP7ExpiredApprovalDeniedAtUse(t *testing.T) {
	issuer, rootPub := newSigner(t, "p7_expiry_issuer")
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: issuer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	reviewer, _ := newSigner(t, "p7_expiry_reviewer")
	approval, err := SignApproval(map[string]any{
		"id": "apr_exp", "delegation_id": delegation.ID, "action": "x.do", "approver": "carol",
		"nonce": "n-exp", "expires_at": "2026-01-01T00:00:00Z", "envelope_digest": digest,
	}, reviewer)
	if err != nil {
		t.Fatal(err)
	}
	result := Validate([]Delegation{delegation}, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: approval, At: "2026-01-02T00:00:00Z",
	})
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "expired") {
		t.Fatalf("expired approval accepted: %+v", result)
	}
}

// P7-R08: a rejection is recorded with a signed receipt, not silently dropped.
func TestP7RejectionMintsSignedReceipt(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wf := NewApprovalWorkflow()
	wrapper.config.ApprovalWorkflow = wf
	wrapperWithHook, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	req, err := wf.Request("ad.credit.purchase", "meta-ads", wrapperWithHook.config.Chain[0].ID, "digest", "cosign_above", "r")
	if err != nil {
		t.Fatal(err)
	}
	reviewer, _ := newSigner(t, "p7_reject_reviewer")
	if _, err := wf.Review(req.ID, false, reviewer, "no"); err != nil {
		t.Fatal(err)
	}
	if len(wrapperWithHook.ledger.Receipts) != 1 {
		t.Fatalf("rejection receipts = %d want 1", len(wrapperWithHook.ledger.Receipts))
	}
	receipt := wrapperWithHook.ledger.Receipts[0]
	if reason := stringField(receipt.Decision, "reason"); !strings.Contains(reason, "approval rejected") {
		t.Fatalf("rejection receipt reason = %q", reason)
	}
	if problems := wrapperWithHook.ledger.VerifyChain(wrapperWithHook.config.Signer.PublicKeys()); len(problems) != 0 {
		t.Fatalf("rejection receipt chain invalid: %v", problems)
	}
}

// P7-R06: dual control needs two distinct approvers with distinct keys; the
// same subject with two keys, or the agent key as one approver, fails.
func TestP7DualControl(t *testing.T) {
	issuer, rootPub := newSigner(t, "p7_dual_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
		"predicates": []any{map[string]any{
			"type": "cosign_above", "path": "/attributes/amount", "value": "10",
			"actions": []any{"x.do"}, "approver_role": "finance-lead", "dual": true,
		}},
	}
	agentSigner, _ := newSigner(t, "p7_dual_agent")
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: issuer, NoPQ: true, ActorPublicPEM: subPubBytes(t, agentSigner),
		})
	if err != nil {
		t.Fatal(err)
	}
	chain := []Delegation{delegation}
	action := map[string]any{"action": "x.do", "system": "sys", "amount": 100}
	wf := NewApprovalWorkflow()
	req, _, err := wf.RequestFromAction(action, delegation.ID, "cosign_above", "r",
		ApprovalContext{ApproverRole: "finance-lead", Dual: true})
	if err != nil {
		t.Fatal(err)
	}
	if !req.Dual {
		t.Fatal("request did not record dual control")
	}
	alice, alicePub := newSigner(t, "p7_dual_alice")
	alice2, _ := newSigner(t, "p7_dual_alice2")
	bob, bobPub := newSigner(t, "p7_dual_bob")
	roles := map[string]string{"alice": "finance-lead", "bob": "finance-lead"}
	trusted := map[string]string{"alice": string(alicePub), "bob": string(bobPub)}
	opts := ValidationOptions{ApproverRoles: roles, RequireTrustedApprover: true, TrustedApproverKeys: trusted}

	approve := func(signer Signer, subject string) {
		t.Helper()
		_, err := wf.ReviewWithAssertion(req.ID, true, signer, "", map[string]any{
			"source": "key", "subject": subject,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	approveExpectError := func(signer Signer, subject string) {
		t.Helper()
		if _, err := wf.ReviewWithAssertion(req.ID, true, signer, "", map[string]any{
			"source": "key", "subject": subject,
		}); err == nil {
			t.Fatalf("same-subject approval unexpectedly succeeded")
		}
	}
	approve(alice, "alice")
	afterFirst, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterFirst.Status != "pending" || afterFirst.Approval != nil {
		t.Fatalf("dual request approved after one approver: status=%q approval=%v", afterFirst.Status, afterFirst.Approval)
	}
	if result := Validate(chain, action, ExampleProfile(), rootPub, opts); result.Outcome == "valid" {
		t.Fatal("single approval satisfied dual control")
	}
	// Same subject, second key: still not dual control.
	approveExpectError(alice2, "alice")
	afterSame, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterSame.Status == "approved" {
		t.Fatal("same-subject second key completed dual control")
	}
	approve(bob, "bob")
	approved, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if approved.Status != "approved" || approved.Approval == nil {
		t.Fatalf("dual request not approved after two distinct approvers: %+v", approved)
	}
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: approved.Approval, ApproverRoles: roles,
		RequireTrustedApprover: true, TrustedApproverKeys: trusted,
	}); result.Outcome != "valid" {
		t.Fatalf("dual approval rejected: %+v", result)
	}
}

// P7-R06 gate path: a compiled dual rule denies the call, creates one dual
// request, one approval is insufficient, two distinct approvers authorize
// exactly one execution.
func TestP7GateDualControlEndToEnd(t *testing.T) {
	t.Setenv("P7_DUAL_SECRET", "p7-dual-secret")
	issuer, issuerPub := newSigner(t, "p7_gate_issuer")
	agentSigner, _ := newSigner(t, "p7_gate_agent")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
		"predicates": []any{map[string]any{
			"type": "cosign_above", "path": "/attributes/amount", "value": "10",
			"actions": []any{"x.do"}, "approver_role": "finance-lead", "dual": true,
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
		atomic.AddInt64(&hits, 1)
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)
	alice, alicePub := newSigner(t, "p7_gate_alice")
	bob, bobPub := newSigner(t, "p7_gate_bob")
	wf := NewApprovalWorkflow()
	gateSigner, _ := newSigner(t, "p7_gate_signer")
	config := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "do_x", Action: "x.do", System: "sys",
			ResourceType: "thing", ResourceIDField: "thing_id",
			AllowedArgs: []string{"thing_id", "amount", "currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, DownstreamURL: downstream.URL,
			DownstreamMethod: "POST", CredentialEnv: "P7_DUAL_SECRET",
		}},
		Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: issuerPub,
		Signer: gateSigner, ApprovalWorkflow: wf,
		ApproverRoles:          map[string]string{"alice": "finance-lead", "bob": "finance-lead"},
		RequireTrustedApprover: true,
		TrustedApproverKeys:    map[string]string{"alice": string(alicePub), "bob": string(bobPub)},
	}
	w, err := NewMCPWrapper(config)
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
	if AsMap(resp["error"]) == nil {
		t.Fatal("dual-gated call allowed without approvals")
	}
	reqID := stringField(AsMap(AsMap(resp["error"])["data"]), "approval_request_id")
	if reqID == "" {
		t.Fatalf("no approval request created: %v", resp)
	}
	req, err := wf.Get(reqID)
	if err != nil {
		t.Fatal(err)
	}
	if !req.Dual || req.ApproverRole != "finance-lead" {
		t.Fatalf("gate request lost dual/role context: %+v", req)
	}
	approve := func(signer Signer, subject string) {
		t.Helper()
		if _, err := wf.ReviewWithAssertion(reqID, true, signer, "", map[string]any{
			"source": "key", "subject": subject,
		}); err != nil {
			t.Fatal(err)
		}
	}
	approve(alice, "alice")
	if resp := call(map[string]any{"approval_request_id": reqID}); AsMap(resp["error"]) == nil {
		t.Fatal("single approval satisfied dual control at the gate")
	}
	approve(bob, "bob")
	if resp := call(map[string]any{"approval_request_id": reqID}); AsMap(resp["error"]) != nil {
		t.Fatalf("dual-approved call denied: %v", resp["error"])
	}
	if atomic.LoadInt64(&hits) != 1 {
		t.Fatalf("downstream hits = %d want 1", atomic.LoadInt64(&hits))
	}
	if resp := call(map[string]any{"approval_request_id": reqID}); AsMap(resp["error"]) == nil {
		t.Fatal("replayed dual approval authorized a second execution")
	}
	if atomic.LoadInt64(&hits) != 1 {
		t.Fatalf("replay reached downstream: hits=%d", atomic.LoadInt64(&hits))
	}
}

// P7-R06 (adversarial round-2 finding 1): a co-approval signed for a
// different envelope/mandate/expiry does not satisfy dual control.
func TestP7DualCoApprovalMustBindSameEnvelope(t *testing.T) {
	chain, rootPub := p7DualChain(t)
	action := map[string]any{"action": "x.do", "system": "sys", "amount": 100}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	alice, alicePub := newSigner(t, "p7_co_alice")
	bob, bobPub := newSigner(t, "p7_co_bob")
	roles := map[string]string{"alice": "finance-lead", "bob": "finance-lead"}
	trusted := map[string]string{"alice": string(alicePub), "bob": string(bobPub)}
	primary, err := SignApproval(map[string]any{
		"id": "apr_primary", "delegation_id": chain[0].ID, "action": "x.do", "approver": "alice",
		"nonce": "req-1", "approves_request_id": "req-1", "expires_at": "2030-01-01T00:00:00Z",
		"envelope_digest": digest, "mandate_head": "head-a",
	}, alice)
	if err != nil {
		t.Fatal(err)
	}
	mkCo := func(overrides map[string]any) map[string]any {
		base := map[string]any{
			"id": "apr_co", "delegation_id": chain[0].ID, "action": "x.do", "approver": "bob",
			"nonce": "req-1", "approves_request_id": "req-1", "expires_at": "2030-01-01T00:00:00Z",
			"envelope_digest": digest, "mandate_head": "head-a",
		}
		for k, v := range overrides {
			base[k] = v
		}
		co, err := SignApproval(base, bob)
		if err != nil {
			t.Fatal(err)
		}
		return co
	}
	validateWith := func(co map[string]any) (bool, string) {
		bundle := map[string]any{}
		for k, v := range primary {
			bundle[k] = v
		}
		bundle["co_approvals"] = []map[string]any{co}
		result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
			Approval: bundle, ApproverRoles: roles, RequireTrustedApprover: true,
			TrustedApproverKeys: trusted, MandateHead: "head-a",
		})
		return result.Outcome == "valid", result.Reason
	}
	if ok, reason := validateWith(mkCo(nil)); !ok {
		t.Fatalf("matching co-approval rejected: %s", reason)
	}
	otherAction := map[string]any{"action": "x.do", "system": "sys", "amount": 999}
	otherDigest, _ := EnvelopeDigest(otherAction)
	if ok, reason := validateWith(mkCo(map[string]any{"envelope_digest": otherDigest})); ok {
		t.Fatalf("cross-envelope co-approval accepted (%s)", reason)
	}
	if ok, _ := validateWith(mkCo(map[string]any{"mandate_head": "head-b"})); ok {
		t.Fatal("wrong-mandate co-approval accepted")
	}
	if ok, _ := validateWith(mkCo(map[string]any{"expires_at": "2020-01-01T00:00:00Z"})); ok {
		t.Fatal("expired co-approval accepted")
	}
}

func p7DualChain(t *testing.T) ([]Delegation, []byte) {
	t.Helper()
	issuer, rootPub := newSigner(t, "p7_dual_helper_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
		"predicates": []any{map[string]any{
			"type": "cosign_above", "path": "/attributes/amount", "value": "10",
			"actions": []any{"x.do"}, "approver_role": "finance-lead", "dual": true,
		}},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: issuer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	return []Delegation{delegation}, rootPub
}

// P7-R06 (adversarial round-2 finding 2): two distinct authenticated subjects
// sharing the server reviewer key complete dual control over a transport.
func TestP7DualControlViaSharedServerKeySubjects(t *testing.T) {
	chain, rootPub := p7DualChain(t)
	action := map[string]any{"action": "x.do", "system": "sys", "amount": 100}
	serverSigner, serverPub := newSigner(t, "p7_server_key")
	roles := map[string]string{"alice@example.com": "finance-lead", "bob@example.com": "finance-lead"}
	trusted := map[string]string{"alice@example.com": string(serverPub), "bob@example.com": string(serverPub)}
	wf := NewApprovalWorkflow()
	req, _, err := wf.RequestFromAction(action, chain[0].ID, "cosign_above", "r",
		ApprovalContext{ApproverRole: "finance-lead", Dual: true, MandateHead: "head-a", ChainHead: chain[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"alice@example.com", "bob@example.com"} {
		if _, err := wf.ReviewWithAssertion(req.ID, true, serverSigner, "", map[string]any{
			"source": "oidc", "issuer": "https://idp.example", "subject": subject,
		}); err != nil {
			t.Fatal(err)
		}
	}
	approved, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if approved.Status != "approved" {
		t.Fatalf("shared-key OIDC dual not completed: %+v", approved)
	}
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: approved.Approval, ApproverRoles: roles, RequireTrustedApprover: true,
		TrustedApproverKeys: trusted, MandateHead: "head-a",
	}); result.Outcome != "valid" {
		t.Fatalf("shared-key OIDC dual rejected: %+v", result)
	}
}

// P7-R10 (adversarial round-2 finding 5): varying amount collapses to the
// same open request; different dual context does not.
func TestP7DedupByActionClassNotEnvelope(t *testing.T) {
	wf := NewApprovalWorkflow()
	a1 := testAction()
	a1["amount"] = 100
	a1["currency"] = "USD"
	a2 := testAction()
	a2["amount"] = 999999
	a2["currency"] = "USD"
	first, created1, err := wf.RequestFromAction(a1, "dlg_1", "cosign_above", "r", ApprovalContext{})
	if err != nil {
		t.Fatal(err)
	}
	second, created2, err := wf.RequestFromAction(a2, "dlg_1", "cosign_above", "r2", ApprovalContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !created1 || created2 || first.ID != second.ID {
		t.Fatalf("amount-variant dedup failed: %v/%v", created1, created2)
	}
	third, created3, err := wf.RequestFromAction(a1, "dlg_1", "cosign_above", "r3", ApprovalContext{Dual: true})
	if err != nil {
		t.Fatal(err)
	}
	if !created3 || third.ID == first.ID {
		t.Fatalf("dual-context request collapsed into non-dual request: created=%v", created3)
	}
}

// P7-R06 (adversarial round-2 finding 3): a co-approval drifting on tool
// schema/manifest digests does not satisfy dual control.
func TestP7DualCoApprovalSchemaDigestMustMatch(t *testing.T) {
	chain, rootPub := p7DualChain(t)
	action := map[string]any{"action": "x.do", "system": "sys", "amount": 100}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	alice, alicePub := newSigner(t, "p7_schema_alice")
	bob, bobPub := newSigner(t, "p7_schema_bob")
	roles := map[string]string{"alice": "finance-lead", "bob": "finance-lead"}
	trusted := map[string]string{"alice": string(alicePub), "bob": string(bobPub)}
	primary, err := SignApproval(map[string]any{
		"id": "apr_p", "delegation_id": chain[0].ID, "action": "x.do", "approver": "alice",
		"nonce": "req-1", "approves_request_id": "req-1", "expires_at": "2030-01-01T00:00:00Z",
		"envelope_digest": digest, "mandate_head": "head-a",
	}, alice)
	if err != nil {
		t.Fatal(err)
	}
	co, err := SignApproval(map[string]any{
		"id": "apr_c", "delegation_id": chain[0].ID, "action": "x.do", "approver": "bob",
		"nonce": "req-1", "approves_request_id": "req-1", "expires_at": "2030-01-01T00:00:00Z",
		"envelope_digest": digest, "mandate_head": "head-a",
		"tool_schema_digest": "schema-b",
	}, bob)
	if err != nil {
		t.Fatal(err)
	}
	bundle := map[string]any{}
	for k, v := range primary {
		bundle[k] = v
	}
	bundle["co_approvals"] = []map[string]any{co}
	result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: bundle, ApproverRoles: roles, RequireTrustedApprover: true,
		TrustedApproverKeys: trusted, MandateHead: "head-a",
	})
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "AP-E005") {
		t.Fatalf("schema-drifted co-approval accepted: %+v", result)
	}
}

// P7-R08 (adversarial round-2 finding 4): a rejection-receipt mint failure is
// surfaced by Review, not silently dropped (request stays rejected).
func TestP7RejectionReceiptFailureSurfaces(t *testing.T) {
	wf := NewApprovalWorkflow()
	wf.OnReject = func(*ApprovalRequest) error { return errors.New("ledger down") }
	req, err := wf.Request("x.do", "sys", "dlg_1", "digest", "cosign_above", "r")
	if err != nil {
		t.Fatal(err)
	}
	reviewer, _ := newSigner(t, "p7_reject_err_reviewer")
	if _, err := wf.Review(req.ID, false, reviewer, "no"); err == nil ||
		!strings.Contains(err.Error(), "record rejection receipt") {
		t.Fatalf("rejection receipt failure not surfaced: %v", err)
	}
	got, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "rejected" {
		t.Fatalf("request status after hook error = %q, want rejected", got.Status)
	}
}

// P7 (adversarial round-2 finding 6): returned requests are deep copies;
// mutating them cannot alter stored state.
func TestP7ReturnedRequestIsDeepCopy(t *testing.T) {
	wf := NewApprovalWorkflow()
	action := testAction()
	action["amount"] = 7500
	action["currency"] = "USD"
	action["amount"] = 7500
	action["currency"] = "USD"
	req, _, err := wf.RequestFromAction(action, "dlg_1", "cosign_above", "r", ApprovalContext{})
	if err != nil {
		t.Fatal(err)
	}
	req.Approval = map[string]any{"approver": "mallory"}
	if amt, ok := req.Amount.(map[string]any); ok {
		amt["value"] = "1"
	}
	got, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Approval != nil {
		t.Fatalf("mutating returned Approval altered stored state: %v", got.Approval)
	}
	if amt, ok := got.Amount.(map[string]any); ok && amt["value"] == "1" {
		t.Fatal("mutating returned Amount altered stored state")
	}
	tomap := got.ToMap()
	if approval, ok := tomap["approval"].(map[string]any); ok && approval != nil {
		approval["approver"] = "mallory"
	}
	again, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if again.Approval != nil {
		t.Fatalf("mutating ToMap approval altered stored state: %v", again.Approval)
	}
}

// P7-R07 (adversarial round-2 finding 7): Slack notification labels reason
// text untrusted and escapes mrkdwn metacharacters.
func TestP7SlackNotifierLabelsAndEscapesReason(t *testing.T) {
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	notifier := &SlackWebhookNotifier{URL: server.URL, Buttons: true}
	req := &ApprovalRequest{
		ID: "apr_req_1", Action: "x.do", System: "sys",
		Reason: "pay |evil| *now* <script> & `code` \\ path _under_ ~tilde~",
	}
	if err := notifier.Notify(req); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	got := stringField(decoded, "text")
	for _, want := range []string{"[untrusted reason]", `\|evil\|`, `\*now\*`, "&lt;script&gt;", "&amp;", "\\`code\\`", `\\ path`, `\_`, `\~`} {
		if !strings.Contains(got, want) {
			t.Fatalf("slack payload missing %q: %s", want, got)
		}
	}
}

// P7-R06 (adversarial round-2 finding 2): dual control completes over the
// shipped HTTP transport with two distinct OIDC subjects sharing the server
// reviewer key.
func TestP7HTTPOIDCDualControlEndToEnd(t *testing.T) {
	chain, rootPub := p7DualChain(t)
	action := map[string]any{"action": "x.do", "system": "sys", "amount": 100}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewOIDCVerifier("https://idp.example.com", "agentid-approvals", rsaJWKS(t, &rsaKey.PublicKey, "rsa-1"))
	if err != nil {
		t.Fatal(err)
	}
	serverSigner, serverPub := newSigner(t, "p7_http_server")
	wf := NewApprovalWorkflow()
	cfg, _ := p4cWriteConfig(t)
	cfg.Chain = chain
	cfg.RootKeyPEM = rootPub
	cfg.ApprovalWorkflow = wf
	cfg.ApprovalReviewer = serverSigner
	cfg.ApproverRoles = map[string]string{"alice@example.com": "finance-lead", "bob@example.com": "finance-lead"}
	cfg.RequireTrustedApprover = true
	cfg.TrustedApproverKeys = map[string]string{
		"alice@example.com": string(serverPub), "bob@example.com": string(serverPub),
	}
	w, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w.config.ApprovalOIDC = verifier
	server := httptest.NewServer(ApprovalHandler(w))
	defer server.Close()

	req, _, err := wf.RequestFromAction(action, chain[0].ID, "cosign_above", "r",
		ApprovalContext{ApproverRole: "finance-lead", Dual: true, MandateHead: "head-a", ChainHead: chain[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	review := func(subject string) int {
		t.Helper()
		claims := baseClaims("https://idp.example.com", "agentid-approvals")
		claims["sub"] = subject
		token := signRS256JWT(t, rsaKey, "rsa-1", claims)
		httpReq, err := http.NewRequest(http.MethodPost, server.URL+"/v1/approvals/"+req.ID+"/review", strings.NewReader(`{"decision":"approve"}`))
		if err != nil {
			t.Fatal(err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := review("alice@example.com"); code != http.StatusOK {
		t.Fatalf("first OIDC review status = %d", code)
	}
	mid, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if mid.Status != "pending" {
		t.Fatalf("dual request approved after one HTTP review: %q", mid.Status)
	}
	if code := review("bob@example.com"); code != http.StatusOK {
		t.Fatalf("second OIDC review status = %d", code)
	}
	approved, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if approved.Status != "approved" || approved.Approval == nil {
		t.Fatalf("HTTP dual not completed: %+v", approved)
	}
	if stringField(approved.Approval, "approver") != "alice@example.com" {
		t.Fatalf("primary approver = %v, want alice subject", approved.Approval["approver"])
	}
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: approved.Approval, ApproverRoles: w.config.ApproverRoles,
		RequireTrustedApprover: true, TrustedApproverKeys: w.config.TrustedApproverKeys,
		MandateHead: "head-a",
	}); result.Outcome != "valid" {
		t.Fatalf("HTTP dual approval rejected by validator: %+v", result)
	}
}

// P7-R10 (adversarial final finding 4): dedup selection is digest-aware and
// deterministic; malformed-expiry pendings never collapse a fresh request.
func TestP7DedupDigestAwareAndMalformedExpiry(t *testing.T) {
	wf := NewApprovalWorkflow()
	action := testAction()
	a1, _, err := wf.RequestFromAction(action, "dlg_1", "cosign_above", "r", ApprovalContext{})
	if err != nil {
		t.Fatal(err)
	}
	// A second request differing only by schema digest must not collapse.
	other, created, err := wf.createRequestForTest(action, "schema-b", "manifest-a")
	if err != nil {
		t.Fatal(err)
	}
	if !created || other.ID == a1.ID {
		t.Fatalf("schema-variant collapsed into first request: created=%v", created)
	}
	// Repeating the schema-B variant collapses to the schema-B request.
	again, createdAgain, err := wf.createRequestForTest(action, "schema-b", "manifest-a")
	if err != nil {
		t.Fatal(err)
	}
	if createdAgain || again.ID != other.ID {
		t.Fatalf("schema-B repeat not collapsed: created=%v id=%s want %s", createdAgain, again.ID, other.ID)
	}
	// Malformed-expiry pending never collapses a fresh request.
	wf.requests[a1.ID].ExpiresAt = "not-a-time"
	fresh, createdFresh, err := wf.RequestFromAction(action, "dlg_1", "cosign_above", "r", ApprovalContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !createdFresh || fresh.ID == a1.ID {
		t.Fatalf("malformed-expiry pending collapsed fresh request: created=%v", createdFresh)
	}
}

// P7 (adversarial final finding 5): mutating nested values in returned
// approvals/resources cannot alter stored workflow state.
func TestP7DeepCopyCoversNestedApprovalState(t *testing.T) {
	wf := NewApprovalWorkflow()
	action := testAction()
	action["amount"] = 7500
	action["currency"] = "USD"
	req, _, err := wf.RequestFromAction(action, "dlg_1", "cosign_above", "r", ApprovalContext{})
	if err != nil {
		t.Fatal(err)
	}
	reviewer, _ := newSigner(t, "p7_deepcopy_reviewer")
	approved, err := wf.Review(req.ID, true, reviewer, "")
	if err != nil {
		t.Fatal(err)
	}
	approved.Approval["approver"] = "mallory"
	if amt, ok := approved.Amount.(map[string]any); ok {
		amt["value"] = "1"
	}
	approved.Resource["type"] = "tampered"
	got, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stringField(got.Approval, "approver") == "mallory" {
		t.Fatal("mutating returned Approval altered stored state")
	}
	// Approvals slice + ToMap deep copies (adversarial P3 residual).
	wf.requests[req.ID].Approvals = []map[string]any{{"approver": "alice", "tags": []string{"x"}}}
	wf.requests[req.ID].Resource["tags"] = []string{"keep"}
	view, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	view.Approvals[0]["approver"] = "mallory"
	view.Approvals[0]["tags"].([]string)[0] = "tampered"
	view.Resource["tags"].([]string)[0] = "tampered"
	viewMap := view.ToMap()
	if am, ok := viewMap["approval"].(map[string]any); ok && am != nil {
		am["approver"] = "mallory"
	}
	if list, ok := viewMap["approvals"].([]map[string]any); ok && len(list) > 0 {
		list[0]["approver"] = "mallory"
	}
	stored, err := wf.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Approvals) == 0 || stringField(stored.Approvals[0], "approver") != "alice" {
		t.Fatalf("mutating returned Approvals altered stored state: %v", stored.Approvals)
	}
	if tags, ok := stored.Approvals[0]["tags"].([]string); !ok || len(tags) == 0 || tags[0] != "x" {
		t.Fatalf("mutating returned []string altered stored state: %v", stored.Approvals[0]["tags"])
	}
	if tags, ok := stored.Resource["tags"].([]string); !ok || len(tags) == 0 || tags[0] != "keep" {
		t.Fatalf("mutating returned Resource []string altered stored state: %v", stored.Resource["tags"])
	}
	if stringField(stored.Approval, "approver") == "mallory" {
		t.Fatal("mutating ToMap approval altered stored state")
	}
	if amt, ok := got.Amount.(map[string]any); ok && amt["value"] == "1" {
		t.Fatal("mutating returned Amount altered stored state")
	}
	if got.Resource["type"] == "tampered" {
		t.Fatal("mutating returned Resource altered stored state")
	}
}

// P7-R06 (adversarial final finding 7): manifest-drift and empty-envelope
// co-approvals are denied by the dual check itself.
func TestP7DualManifestAndEmptyEnvelopeDenied(t *testing.T) {
	chain, rootPub := p7DualChain(t)
	action := map[string]any{"action": "x.do", "system": "sys", "amount": 100, "tool_manifest_digest": "manifest-a"}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	alice, alicePub := newSigner(t, "p7_dm_alice")
	bob, bobPub := newSigner(t, "p7_dm_bob")
	roles := map[string]string{"alice": "finance-lead", "bob": "finance-lead"}
	trusted := map[string]string{"alice": string(alicePub), "bob": string(bobPub)}
	primary, err := SignApproval(map[string]any{
		"id": "apr_p", "delegation_id": chain[0].ID, "action": "x.do", "approver": "alice",
		"nonce": "req-1", "approves_request_id": "req-1", "expires_at": "2030-01-01T00:00:00Z",
		"envelope_digest": digest, "mandate_head": "head-a",
		"tool_manifest_digest": "manifest-a",
	}, alice)
	if err != nil {
		t.Fatal(err)
	}
	coBase := map[string]any{
		"id": "apr_c", "delegation_id": chain[0].ID, "action": "x.do", "approver": "bob",
		"nonce": "req-1", "approves_request_id": "req-1", "expires_at": "2030-01-01T00:00:00Z",
		"envelope_digest": digest, "mandate_head": "head-a",
		"tool_manifest_digest": "manifest-b",
	}
	co, err := SignApproval(coBase, bob)
	if err != nil {
		t.Fatal(err)
	}
	bundle := map[string]any{}
	for k, v := range primary {
		bundle[k] = v
	}
	bundle["co_approvals"] = []map[string]any{co}
	result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: bundle, ApproverRoles: roles, RequireTrustedApprover: true,
		TrustedApproverKeys: trusted, MandateHead: "head-a",
	})
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "AP-E005") {
		t.Fatalf("manifest-drifted co-approval accepted: %+v", result)
	}
	// Empty-envelope primary: dual check denies even before envelope binding.
	emptyPrimary, err := SignApproval(map[string]any{
		"id": "apr_p2", "delegation_id": chain[0].ID, "action": "x.do", "approver": "alice",
		"nonce": "req-1", "approves_request_id": "req-1", "expires_at": "2030-01-01T00:00:00Z",
		"mandate_head": "head-a",
	}, alice)
	if err != nil {
		t.Fatal(err)
	}
	emptyBundle := map[string]any{}
	for k, v := range emptyPrimary {
		emptyBundle[k] = v
	}
	emptyBundle["co_approvals"] = []map[string]any{co}
	if ok, why := checkDualApproval(emptyBundle, chain[0], "finance-lead", ValidationOptions{
		ApproverRoles: roles, RequireTrustedApprover: true, TrustedApproverKeys: trusted,
	}); ok || !strings.Contains(why, "envelope") {
		t.Fatalf("empty-envelope dual accepted by checkDualApproval: ok=%v why=%s", ok, why)
	}
}

// createRequestForTest drives createRequest with explicit schema digests.
func (w *ApprovalWorkflow) createRequestForTest(action map[string]any, schemaDigest, manifestDigest string) (*ApprovalRequest, bool, error) {
	digest, err := EnvelopeDigest(action)
	if err != nil {
		return nil, false, err
	}
	envelope, err := BuildEnvelope(action)
	if err != nil {
		return nil, false, err
	}
	return w.createRequest(envelope.Action, envelope.System, "dlg_1", digest, schemaDigest, manifestDigest,
		"cosign_above", "r", ApprovalContext{}, "", envelope.Attributes["amount"], envelope.Resource)
}
