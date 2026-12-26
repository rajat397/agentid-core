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

// --- shared P4-B helpers ---------------------------------------------------

func p4bWrapper(t *testing.T, mutate func(*MCPWrapperConfig)) (*MCPWrapper, *int64) {
	t.Helper()
	t.Setenv("P4B_SECRET", "p4b-secret")
	var hits int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)
	subject := map[string]any{"type": "human", "id": "usr_p4b"}
	constraints := map[string]any{"permissions": []any{map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads"}}}
	rootSigner, rootPub := newSigner(t, "p4b_root")
	leafSigner, _ := newSigner(t, "p4b_leaf")
	root, err := CreateDelegation(nil, subject, "root-agent", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: rootSigner, NoPQ: true, ActorPublicPEM: leafPubBytes(t, leafSigner)})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := CreateDelegation(nil, subject, "leaf-agent", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: leafSigner, NoPQ: true, Parent: &root})
	if err != nil {
		t.Fatal(err)
	}
	config := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
			ResourceType: "ad_credit_account", ResourceIDField: "account",
			AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, DownstreamURL: downstream.URL,
			DownstreamMethod: "POST", CredentialEnv: "P4B_SECRET",
		}},
		Chain: []Delegation{root, leaf}, Profile: mcpTestProfile(), RootKeyPEM: rootPub,
		Signer: leafSigner,
	}
	if mutate != nil {
		mutate(&config)
	}
	wrapper, err := NewMCPWrapper(config)
	if err != nil {
		t.Fatal(err)
	}
	return wrapper, &hits
}

func p4bPrincipal(subject string) PrincipalRef {
	return PrincipalRef{Kind: "human", Issuer: "https://accounts.example.com", Subject: subject}
}

type p4bFailSigner struct{ Signer }

func (p4bFailSigner) Sign(any) (Signature, error) { return Signature{}, errors.New("signer down") }
func (p4bFailSigner) SignRaw([]byte) (string, error) {
	return "", errors.New("signer down")
}

func errorText(t *testing.T, resp map[string]any) string {
	t.Helper()
	return stringField(AsMap(resp["error"]), "message")
}

// --- R07 kill switches ------------------------------------------------------

// P4-B (P4-R07): an agent kill switch denies the next call with a receipt
// naming the switch; a parent-scope switch denies descendants; a mandate
// switch denies only its digest; fleet denies everything. Re-enable requires
// a distinct actor AND distinct key (rotation-ceremony dual control).
func TestP4BKillSwitchScopesAndDualControlReEnable(t *testing.T) {
	activator, _ := newSigner(t, "p4b_activator")
	other, _ := newSigner(t, "p4b_other")
	// P4-C security fix: enabling transitions (re-enable) require pinned trusted keys.
	store := NewKillSwitchStore("", p4cTrustedKeys(activator, other))
	wrapper, hits := p4bWrapper(t, func(c *MCPWrapperConfig) {
		c.KillSwitches = store
		c.MandateDigest = "digest-p4b"
	})
	if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("live chain denied before activation: %v", resp["error"])
	}
	before := atomic.LoadInt64(hits)

	// agent:leaf-agent scope.
	rec, err := store.Activate("agent:leaf-agent", p4bPrincipal("alice"), activator)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ActivatedBy.Subject != "alice" || rec.ActivatedAt.IsZero() || rec.Signature.Value == "" {
		t.Fatalf("activation record incomplete: %+v", rec)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("kill-switched agent allowed the next call")
	}
	if atomic.LoadInt64(hits) != before {
		t.Fatal("kill-switched call reached downstream")
	}
	reason := lastReceiptReason(t, wrapper)
	for _, want := range []string{"LC-E006", "agent:leaf-agent", "alice"} {
		if !strings.Contains(reason, want) {
			t.Fatalf("denial receipt does not name the switch (%q missing): %s", want, reason)
		}
	}
	// Re-enable by the activator (same identity, new key) is refused; by a
	// different identity with the same key is refused; distinct both works.
	if _, err := store.ReEnable("agent:leaf-agent", p4bPrincipal("alice"), other); err == nil {
		t.Fatal("re-enable by activator identity accepted")
	}
	if _, err := store.ReEnable("agent:leaf-agent", p4bPrincipal("bob"), activator); err == nil {
		t.Fatal("re-enable with activator key accepted")
	}
	re, err := store.ReEnable("agent:leaf-agent", p4bPrincipal("bob"), other)
	if err != nil {
		t.Fatalf("dual-control re-enable refused: %v", err)
	}
	if re.ReEnabledBy == nil || re.ReEnabledBy.Subject != "bob" || re.ReEnabledAt == nil || re.ReEnabledAt.IsZero() {
		t.Fatalf("re-enable fields not recorded: %+v", re)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("re-enabled agent still denied: %v", resp["error"])
	}

	// Parent scope denies the descendant leaf.
	if _, err := store.Activate("agent:root-agent", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("parent-scope kill switch did not deny descendant")
	}
	if _, err := store.ReEnable("agent:root-agent", p4bPrincipal("bob"), other); err != nil {
		t.Fatal(err)
	}
	// Mandate scope: a different digest does not match (control), the gate's
	// digest does.
	if _, err := store.Activate("mandate:other-digest", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("foreign mandate kill switch denied the call: %v", resp["error"])
	}
	if _, err := store.Activate("mandate:digest-p4b", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("mandate kill switch did not deny")
	}
	if _, err := store.ReEnable("mandate:digest-p4b", p4bPrincipal("bob"), other); err != nil {
		t.Fatal(err)
	}
	// Fleet scope denies everything beneath it.
	if _, err := store.Activate("fleet", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("fleet kill switch did not deny")
	}
	if _, err := store.ReEnable("fleet", p4bPrincipal("bob"), other); err != nil {
		t.Fatal(err)
	}
	// Malformed scopes are refused at activation.
	for _, scope := range []string{"", "agent:", "mandate:", "system:meta-ads", "everything"} {
		if _, err := store.Activate(scope, p4bPrincipal("alice"), activator); err == nil {
			t.Errorf("kill switch scope %q activated", scope)
		}
	}
}

// P4-B (P4-R07): unreadable/corrupt switch state denies (unknown state), and
// a persisted switch survives a store reload with its signature verifiable.
func TestP4BKillSwitchCorruptStateDeniesAndPersists(t *testing.T) {
	dir := t.TempDir()
	activator, _ := newSigner(t, "p4b_persist")
	store := NewKillSwitchStore(dir, nil)
	if _, err := store.Activate("agent:leaf-agent", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	reloaded := NewKillSwitchStore(dir, nil)
	wrapper, hits := p4bWrapper(t, func(c *MCPWrapperConfig) { c.KillSwitches = reloaded })
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("persisted kill switch did not deny after reload")
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatal("call reached downstream under persisted kill switch")
	}
	// Corrupt the persisted state: the next call must deny, not allow.
	path := filepath.Join(dir, "kill-switches.json")
	validBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("corrupt kill-switch state allowed the call")
	}
	if reason := lastReceiptReason(t, wrapper); !strings.Contains(reason, "LC-E006") {
		t.Fatalf("corrupt-state denial does not name LC-E006: %s", reason)
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatal("call reached downstream under corrupt kill-switch state")
	}
	// A tampered (still parseable) record fails signature verification and
	// also denies rather than being silently dropped.
	store2 := NewKillSwitchStore(dir, nil)
	if err := os.WriteFile(path, validBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	data := validBytes
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	records := doc["records"].([]any)
	records[0].(map[string]any)["scope"] = "agent:someone-else"
	tampered, _ := json.Marshal(doc)
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper2, _ := p4bWrapper(t, func(c *MCPWrapperConfig) { c.KillSwitches = store2 })
	if resp := p4Call(wrapper2); AsMap(resp["error"]) == nil {
		t.Fatal("tampered kill-switch record was silently dropped (call allowed)")
	}
}

// P4-B (P4-R07, signer-down): with the receipt signer down the denial still
// stands; only the signed receipt is lost (P13-R01(a) via appendDenialReceipt).
func TestP4BKillSwitchDeniesWhenSignerDown(t *testing.T) {
	activator, _ := newSigner(t, "p4b_sd")
	store := NewKillSwitchStore("", nil)
	if _, err := store.Activate("fleet", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	var leafSigner Signer
	wrapper, hits := p4bWrapper(t, func(c *MCPWrapperConfig) {
		c.KillSwitches = store
		leafSigner = c.Signer
		c.Signer = p4bFailSigner{c.Signer}
	})
	_ = leafSigner
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("kill-switched call allowed with signer down")
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatal("call reached downstream with signer down under kill switch")
	}
}

// --- R06 break-glass ---------------------------------------------------------

func p4bGrant(t *testing.T, store *BreakGlassStore, id, scope string, expires time.Time, signers ...Signer) BreakGlassGrant {
	t.Helper()
	grant, err := store.Request(id, scope, "oncall", "incident INC-1", p4bPrincipal("requester"), expires)
	if err != nil {
		t.Fatal(err)
	}
	sigs := make([]BreakGlassSignature, 0, len(signers))
	for i, s := range signers {
		sig, err := BreakGlassSignatureFor(s, string(rune('a'+i))+"-identity", grant)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, sig)
	}
	grant, err = store.Grant(id, sigs)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

// P4-B (P4-R06): lifecycle requested->granted->active->expired->
// review_pending->closed; one signature refused (LC-E008); same key/identity
// twice refused; expired denied (LC-E005); closure without review receipt
// refused; reactivation of an expired grant refused.
func TestP4BBreakGlassLifecycle(t *testing.T) {
	s1, _ := newSigner(t, "p4b_bg1")
	s2, _ := newSigner(t, "p4b_bg2")
	// P4-C security fix: break-glass enabling transitions require pinned trusted keys.
	store := NewBreakGlassStore("", p4cTrustedKeys(s1, s2))
	future := time.Now().Add(time.Hour)

	// One signature is refused with LC-E008.
	grant, err := store.Request("bg1", "system:meta-ads", "oncall", "incident", p4bPrincipal("req"), future)
	if err != nil {
		t.Fatal(err)
	}
	one, err := BreakGlassSignatureFor(s1, "alice", grant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Grant("bg1", []BreakGlassSignature{one}); err == nil ||
		!strings.Contains(err.Error(), "LC-E008") {
		t.Fatalf("single-signature grant accepted or mis-coded: %v", err)
	}
	// Two signatures from the same identity are refused.
	dup, err := BreakGlassSignatureFor(s2, "alice", grant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Grant("bg1", []BreakGlassSignature{one, dup}); err == nil ||
		!strings.Contains(err.Error(), "LC-E008") {
		t.Fatalf("same-identity dual signature accepted: %v", err)
	}
	// Two distinct keys + identities grant.
	dup, err = BreakGlassSignatureFor(s2, "bob", grant)
	if err != nil {
		t.Fatal(err)
	}
	granted, err := store.Grant("bg1", []BreakGlassSignature{one, dup})
	if err != nil {
		t.Fatalf("dual-signed grant refused: %v", err)
	}
	if granted.State != "granted" {
		t.Fatalf("state = %q want granted", granted.State)
	}
	active, err := store.Activate("bg1")
	if err != nil {
		t.Fatal(err)
	}
	if active.State != "active" {
		t.Fatalf("state = %q want active", active.State)
	}
	// Cannot close an active (unreviewed) grant.
	if _, err := store.Close("bg1", "rcp_review"); err == nil {
		t.Fatal("active grant closed without expiry/review")
	}
	// Expire it: advance the store clock past expiry. Denied (LC-E005),
	// reactivation refused, review then closure with receipt works, closure
	// without a receipt does not.
	store.now = func() time.Time { return future.Add(time.Minute) }
	if _, err := store.ActiveFor("ad.credit.purchase", "meta-ads", nil, ""); err == nil ||
		!strings.Contains(err.Error(), "LC-E005") {
		t.Fatalf("expired grant presented as active: %v", err)
	}
	if _, err := store.Activate("bg1"); err == nil {
		t.Fatal("expired grant reactivated")
	}
	review, err := store.BeginReview("bg1")
	if err != nil {
		t.Fatalf("expired grant did not move to review_pending: %v", err)
	}
	if review.State != "review_pending" {
		t.Fatalf("state = %q want review_pending", review.State)
	}
	if _, err := store.Close("bg1", ""); err == nil {
		t.Fatal("unreviewed grant closed without review receipt")
	}
	closed, err := store.Close("bg1", "rcp_review_1")
	if err != nil {
		t.Fatalf("reviewed closure refused: %v", err)
	}
	if closed.State != "closed" || closed.ReviewReceiptID != "rcp_review_1" {
		t.Fatalf("closed grant malformed: %+v", closed)
	}
	// Structural requirements at request: scope, role, justification, expiry.
	for _, req := range []struct {
		id, scope, role, just string
		exp                   time.Time
	}{
		{"x1", "", "oncall", "incident", future},
		{"x2", "system:meta-ads", "", "incident", future},
		{"x3", "system:meta-ads", "oncall", "", future},
		{"x4", "system:meta-ads", "oncall", "incident", time.Time{}},
	} {
		if _, err := store.Request(req.id, req.scope, req.role, req.just, p4bPrincipal("req"), req.exp); err == nil {
			t.Errorf("grant request %+v accepted", req)
		}
	}
}

// P4-B (P4-R06 gate consumption): an active dual-signed grant under a
// mandate BreakGlassRule substitutes ONLY for recertification re-approval
// (documented narrow consumption). It never substitutes without the mandate
// rule, and an expired grant is denied LC-E005. Permission/status/kill-switch
// checks are unaffected (they run before/independent of this allowance).
func TestP4BBreakGlassGateConsumptionIsScoped(t *testing.T) {
	s1, _ := newSigner(t, "p4b_gg1")
	s2, _ := newSigner(t, "p4b_gg2")
	bg := NewBreakGlassStore("", p4cTrustedKeys(s1, s2))
	grant := p4bGrant(t, bg, "bg-gate", "system:meta-ads", time.Now().Add(time.Hour), s1, s2)
	if _, err := bg.Activate(grant.ID); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	recerts := NewRecertStore("", nil)
	wrapper, hits := p4bWrapper(t, func(c *MCPWrapperConfig) {
		c.MandateDigest = "digest-bg"
		c.MandateIssuedAt = now.Add(-48 * time.Hour)
		c.RecertifyEvery = time.Hour
		c.Recerts = recerts
		c.BreakGlass = bg
		c.BreakGlassRule = &BreakGlassRule{Role: "oncall", Dual: true, ReviewRequired: true}
	})
	if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("active scoped break-glass did not substitute recert re-approval: %v", resp["error"])
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("hits=%d want 1", atomic.LoadInt64(hits))
	}
	// Without a mandate break-glass rule the same grant is inert.
	wrapper2, hits2 := p4bWrapper(t, func(c *MCPWrapperConfig) {
		c.MandateDigest = "digest-bg"
		c.MandateIssuedAt = now.Add(-48 * time.Hour)
		c.RecertifyEvery = time.Hour
		c.Recerts = recerts
		c.BreakGlass = bg
	})
	if resp := p4Call(wrapper2); AsMap(resp["error"]) == nil {
		t.Fatal("break-glass allowed without a mandate rule")
	}
	if atomic.LoadInt64(hits2) != 0 {
		t.Fatal("call reached downstream without mandate break-glass rule")
	}
	// Expire the grant: LC-E005 denial.
	bg.now = func() time.Time { return now.Add(2 * time.Hour) }
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("expired break-glass substituted recert re-approval")
	}
	if reason := lastReceiptReason(t, wrapper); !strings.Contains(reason, "LC-E005") &&
		!strings.Contains(reason, "recert_due") {
		t.Fatalf("expired-grant denial reason unexpected: %s", reason)
	}
}

// --- R10 recertification -----------------------------------------------------

// P4-B (P4-R10): past recertify_every from issuance/last recertification the
// mandate is recert_due and consequential actions are blocked without a
// recorded re-approval; a valid signed recertification record re-allows; a
// wrong-digest record is rejected and does not clear the due state.
func TestP4BRecertDueBlocksAndRecertRecordReallows(t *testing.T) {
	now := time.Now().UTC()
	// signer created below; store is pinned after signer creation
	deciderEarly, _ := newSigner(t, "p4b_recert_pinned")
	recerts := NewRecertStore("", p4cTrustedKeys(deciderEarly))
	wrapper, hits := p4bWrapper(t, func(c *MCPWrapperConfig) {
		c.MandateDigest = "digest-recert"
		c.MandateVersion = 1
		c.MandateIssuedAt = now.Add(-48 * time.Hour)
		c.RecertifyEvery = 24 * time.Hour
		c.Recerts = recerts
	})
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("recert_due consequential action allowed without re-approval")
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatal("recert_due call reached downstream")
	}
	if reason := lastReceiptReason(t, wrapper); !strings.Contains(reason, "recert_due") {
		t.Fatalf("denial does not name recert_due: %s", reason)
	}
	decider := deciderEarly
	// Wrong-digest record: rejected as evidence for this mandate.
	wrong, err := recerts.Record("other-digest", 1, "recertified", p4bPrincipal("carol"), decider, now)
	if err != nil {
		t.Fatal(err)
	}
	// P4-C: verification requires pinned trusted keys (nil fails closed).
	if err := VerifyRecertification(wrong, "digest-recert", 1, nil); err == nil {
		t.Fatal("wrong-digest recertification record verified with nil trusted keys")
	}
	if err := VerifyRecertification(wrong, "digest-recert", 1, p4cTrustedKeys(decider)); err == nil {
		t.Fatal("wrong-digest recertification record verified for this mandate")
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("wrong-digest recertification cleared recert_due")
	}
	// Valid signed record for this digest/version clears the due state.
	if _, err := recerts.Record("digest-recert", 1, "recertified", p4bPrincipal("carol"), decider, now); err != nil {
		t.Fatal(err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("validly recertified mandate still denied: %v", resp["error"])
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("hits=%d want 1", atomic.LoadInt64(hits))
	}
	// Pure due computation: anchor is max(issuance, last recertification).
	if !RecertDue(now.Add(-48*time.Hour), time.Time{}, 24*time.Hour, now) {
		t.Fatal("48h-old mandate with 24h recert period not due")
	}
	if RecertDue(now.Add(-time.Hour), time.Time{}, 24*time.Hour, now) {
		t.Fatal("1h-old mandate with 24h recert period due")
	}
	if RecertDue(now.Add(-48*time.Hour), now.Add(-time.Hour), 24*time.Hour, now) {
		t.Fatal("recently recertified mandate still due")
	}
	if RecertDue(now.Add(-48*time.Hour), time.Time{}, 0, now) {
		t.Fatal("zero recert period treated as due (no anchor invented)")
	}
}

// P4-B (P4-R10 via approval workflow): a recert_due denial raises a
// recertification approval obligation; an approved, envelope-bound request
// lets the retry proceed (single-use through the existing workflow).
func TestP4BRecertDueApprovalWorkflowPath(t *testing.T) {
	now := time.Now().UTC()
	wf := NewApprovalWorkflow()
	reviewer, _ := newSigner(t, "p4b_recert_reviewer")
	wrapper, _ := p4bWrapper(t, func(c *MCPWrapperConfig) {
		c.MandateDigest = "digest-recert-wf"
		c.MandateIssuedAt = now.Add(-48 * time.Hour)
		c.RecertifyEvery = 24 * time.Hour
		c.Recerts = NewRecertStore("", nil)
		c.ApprovalWorkflow = wf
	})
	resp := p4Call(wrapper)
	if AsMap(resp["error"]) == nil {
		t.Fatal("recert_due allowed without approval")
	}
	data := AsMap(AsMap(resp["error"])["data"])
	reqID := stringField(data, "approval_request_id")
	if reqID == "" {
		t.Fatalf("recert_due denial raised no approval request: %v", resp["error"])
	}
	req, err := wf.Get(reqID)
	if err != nil {
		t.Fatal(err)
	}
	if req.Obligation != "recertification" {
		t.Fatalf("obligation = %q want recertification", req.Obligation)
	}
	if _, err := wf.Review(reqID, true, reviewer, "recertified for incident"); err != nil {
		t.Fatal(err)
	}
	retry := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"amount": 100, "currency": "USD", "account": "a", "approval_request_id": reqID,
		}},
	})
	if AsMap(retry["error"]) != nil {
		t.Fatalf("approved recertification retry denied: %v", retry["error"])
	}
}

// --- R08 offline status age --------------------------------------------------

// P4-B (P4-R08): the offline report states relied status age, distinguishes
// CURRENT from VALID_AT_DECISION_TIME past max-age, and reports a referenced
// revocation as REVOKED — never plain valid.
func TestP4BOfflineStatusAgeReport(t *testing.T) {
	signer, _ := newSigner(t, "p4b_offline")
	now := time.Now()
	fresh := mustStatusToken(t, signer, []int{StatusValid, StatusValid}, int(now.Unix()), 1)
	bundle := EvidenceBundle{
		Profile:      ExampleProfile().Document(),
		SignerKeys:   signer.PublicKeys(),
		Delegations:  []map[string]any{{"status_list": map[string]any{"idx": 1, "uri": "https://example.invalid/status"}}},
		StatusTokens: []string{fresh},
	}
	entries := OfflineStatusReport(bundle, now)
	if len(entries) != 1 || entries[0].Label != OfflineStatusCurrent {
		t.Fatalf("fresh token not CURRENT: %+v", entries)
	}
	if entries[0].MaxAgeSeconds <= 0 || entries[0].AgeSeconds < 0 {
		t.Fatalf("fresh entry lacks age/max-age: %+v", entries[0])
	}
	// Past max-age: old iat, ttl 300.
	oldIat := now.Add(-2 * time.Hour)
	oldTok, err := BuildStatusToken("https://example.invalid/status", []int{StatusValid, StatusValid}, signer, int(oldIat.Unix()), int(oldIat.Unix())+3600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	bundle.StatusTokens = []string{oldTok}
	entries = OfflineStatusReport(bundle, now)
	if len(entries) != 1 || entries[0].Label != OfflineStatusValidAtDecisionTime {
		t.Fatalf("past-max-age token not VALID_AT_DECISION_TIME: %+v", entries)
	}
	if entries[0].AgeSeconds < 7000 {
		t.Fatalf("age not reported honestly: %+v", entries[0])
	}
	if strings.Contains(entries[0].Label, "CURRENT") {
		t.Fatalf("past max-age labeled current: %+v", entries[0])
	}
	// Referenced revocation: idx 1 revoked, fresh token -> REVOKED, never valid.
	revTok := mustStatusToken(t, signer, []int{StatusValid, StatusRevoked}, int(now.Unix()), 2)
	bundle.StatusTokens = []string{revTok}
	entries = OfflineStatusReport(bundle, now)
	if len(entries) != 1 || entries[0].Label != OfflineStatusRevoked {
		t.Fatalf("referenced revocation not REVOKED: %+v", entries)
	}
	if !entries[0].ReferencedRevoked {
		t.Fatalf("referenced revocation not flagged: %+v", entries[0])
	}
	// Unreferenced revocation (idx 0 revoked, delegation references idx 1):
	// current for the referenced subject.
	unref := mustStatusToken(t, signer, []int{StatusRevoked, StatusValid}, int(now.Unix()), 3)
	bundle.StatusTokens = []string{unref}
	entries = OfflineStatusReport(bundle, now)
	if entries[0].Label == OfflineStatusRevoked {
		t.Fatalf("unreferenced revocation revoked the report: %+v", entries[0])
	}
}

// P4-B (P4-R08 CLI): evidence verify prints status age/max-age; past max-age
// prints VALID_AT_DECISION_TIME (never plain VERIFIED), exits 2 by default
// and 0 with --historical (authority_now label retained).
func TestP4BEvidenceVerifyPrintsStatusAge(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	oldIat := int(now.Add(-2 * time.Hour).Unix())
	oldTok, err := BuildStatusToken("https://example.invalid/status", []int{StatusValid, StatusValid}, demo.signer, oldIat, oldIat+3600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{oldTok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := WriteBundle(path, bundle); err != nil {
		t.Fatal(err)
	}
	stdout, _, code := runCLI(t, "evidence", "verify", "--self-consistent", "--file", path)
	if !strings.Contains(stdout, "VALID_AT_DECISION_TIME") {
		t.Fatalf("past-max-age verify did not print VALID_AT_DECISION_TIME: %s", stdout)
	}
	if !strings.Contains(stdout, "status_age=") {
		t.Fatalf("verify did not state relied status age: %s", stdout)
	}
	if strings.Contains(stdout, "evidence bundle VERIFIED (") {
		t.Fatalf("past-max-age bundle printed plain VERIFIED: %s", stdout)
	}
	if code != 2 {
		t.Fatalf("exit = %d want 2 (UNVERIFIED: authority-now claim refused by default)", code)
	}
	if !strings.Contains(stdout, "authority_now=VALID_AT_DECISION_TIME") {
		t.Fatalf("authority_now label missing: %s", stdout)
	}
	// With --historical the historical verdict may succeed, still labeled.
	stdoutH, _, codeH := runCLI(t, "evidence", "verify", "--self-consistent", "--historical", "--file", path)
	if codeH != 0 {
		t.Fatalf("--historical exit = %d want 0: %s", codeH, stdoutH)
	}
	if !strings.Contains(stdoutH, "authority_now=VALID_AT_DECISION_TIME") {
		t.Fatalf("--historical lost authority_now label: %s", stdoutH)
	}
	// Fresh token: current, plain verdict, exit 0 path unchanged.
	freshTok := mustStatusToken(t, demo.signer, []int{StatusValid, StatusValid}, int(now.Unix()), 1)
	bundle2, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{freshTok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	path2 := filepath.Join(t.TempDir(), "bundle.json")
	if err := WriteBundle(path2, bundle2); err != nil {
		t.Fatal(err)
	}
	stdout2, _, code2 := runCLI(t, "evidence", "verify", "--self-consistent", "--file", path2)
	if code2 != 0 || !strings.Contains(stdout2, "status_age=") {
		t.Fatalf("fresh verify exit=%d out=%s", code2, stdout2)
	}
}

// --- R11 push channel ---------------------------------------------------------

// P4-B (P4-R11): the push ingestion seam is the same signed monotonic bounded
// contract as pull (RefreshStatus). A pushed revocation shortens the bound;
// a subsequent older pull (or status-file rollback) cannot resurrect it; an
// unsigned/wrong-key push is rejected.
func TestP4BPushIngestCannotResurrect(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4b_push_status")
	rootSigner, rootPub := newSigner(t, "p4b_push_root")
	leafSigner, _ := newSigner(t, "p4b_push_leaf")
	now := int(time.Now().Unix())
	tokenV1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wrapper, hits := p4StatusWrapper(t, tokenV1, statusSigner, rootPub, rootSigner, leafSigner)
	if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("live chain denied: %v", resp["error"])
	}
	// Push revocation (deployment-provided channel feeding the seam).
	tokenV2 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusRevoked}, now, 2)
	if err := wrapper.IngestStatusPush(tokenV2); err != nil {
		t.Fatalf("push revocation refused: %v", err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("pushed revocation did not deny the next call")
	}
	// Pull rollback with the older valid list cannot resurrect.
	if err := wrapper.RefreshStatus(tokenV1, statusSigner.PublicKeys(), 60); err == nil ||
		!strings.Contains(err.Error(), "LC-E003") {
		t.Fatalf("pull rollback accepted after push: %v", err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("pull rollback resurrected revoked authority after push")
	}
	// Wrong-key push is rejected (contract: signed).
	forger, _ := newSigner(t, "p4b_push_forger")
	forged := mustStatusToken(t, forger, []int{StatusValid, StatusValid}, now, 3)
	if err := wrapper.IngestStatusPush(forged); err == nil {
		t.Fatal("unsigned/wrong-key push accepted")
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("hits=%d want 1 (no post-revocation call reached downstream)", atomic.LoadInt64(hits))
	}
}

// P4-B (P4-R11/R04 reload path): a SIGHUP/reload whose configuration carries
// an older status list than the serving pin is refused (LC-E003); the serving
// revocation pin survives.
func TestP4BReloadCannotRollBackStatusPin(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, dir)

	statusSigner, _ := newSigner(t, "p4b_reload_status")
	now := int(time.Now().Unix())
	v2 := mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked}, now, 2)
	if err := w.RefreshStatus(v2, statusSigner.PublicKeys(), 300); err != nil {
		t.Fatalf("seed revocation pin refused: %v", err)
	}
	if w.statusVersion != 2 {
		t.Fatalf("pin = %d want 2", w.statusVersion)
	}
	// Point the on-disk configuration at the older v1 (valid) list.
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	tokenPath := filepath.Join(dir, "status.jwt")
	if err := os.WriteFile(tokenPath, []byte(v1), 0o644); err != nil {
		t.Fatal(err)
	}
	keysPath := filepath.Join(dir, "status-keys.json")
	keysJSON, _ := json.Marshal(statusSigner.PublicKeys())
	if err := os.WriteFile(keysPath, keysJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "mcp.json")
	doc := readJSONDoc(t, configPath)
	doc["status_token"] = tokenPath
	doc["status_keys"] = keysPath
	writeJSONDoc(t, configPath, doc)

	if err := w.Reload(); err == nil || !strings.Contains(err.Error(), "LC-E003") {
		t.Fatalf("reload with rolled-back status list accepted: %v", err)
	}
	if w.statusVersion != 2 {
		t.Fatalf("reload replaced pin with %d; revocation resurrected", w.statusVersion)
	}
}

// --- compile stamps -----------------------------------------------------------

// P4-B: compile stamps recertify_every and the break_glass rule into mcp.json
// so the gate consumes the mandate's values (plus the existing mandate digest).
func TestP4BCompileStampsLifecycleFields(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "https://example.invalid/downstream")
	doc := readJSONDoc(t, mandatePath)
	doc["break_glass"] = map[string]any{"role": "oncall", "dual": true, "review_required": true}
	patched := filepath.Join(t.TempDir(), "mandate.json")
	writeJSONDoc(t, patched, doc)
	out := t.TempDir()
	if _, _, code := runCLI(t, "compile", "--mandate", patched, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile failed")
	}
	config := readJSONDoc(t, filepath.Join(out, "mcp.json"))
	if got := stringField(config, "recertify_every"); got != "720h" {
		t.Fatalf("mcp.json recertify_every = %q want 720h", got)
	}
	bg := AsMap(config["break_glass"])
	if stringField(bg, "role") != "oncall" || bg["dual"] != true || bg["review_required"] != true {
		t.Fatalf("mcp.json break_glass not stamped: %v", config["break_glass"])
	}
	if stringField(config, "mandate_digest") == "" {
		t.Fatal("mcp.json mandate_digest missing")
	}
}
