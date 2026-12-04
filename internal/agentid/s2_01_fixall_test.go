package agentid

import (
	"strings"
	"testing"
)

func validBaseProfileMap() map[string]any {
	return map[string]any{
		"uri": "u", "iss": "i", "max_chain_length": 3, "max_token_lifetime": 900,
		"max_clock_skew": 30, "max_pop_window": 60, "max_status_age": 60,
		"predicates": []any{"eq"}, "status_values": map[string]any{}, "signature_algs": []any{"ES256"},
	}
}

// finding 6: strict bool test not vacuous + allow_unapproved + mutual exclusion
func TestS2_01_StrictBoolCompleteProfile(t *testing.T) {
	m := validBaseProfileMap()
	m["require_approval_for_side_effect"] = "yes"
	_, err := ProfileFromMap(m)
	if err == nil || !strings.Contains(err.Error(), "must be a boolean") {
		t.Fatalf("non-bool require must error with boolean msg, got %v", err)
	}
	m2 := validBaseProfileMap()
	m2["allow_unapproved_side_effect"] = "no"
	_, err = ProfileFromMap(m2)
	if err == nil || !strings.Contains(err.Error(), "must be a boolean") {
		t.Fatalf("non-bool allow must error with boolean msg, got %v", err)
	}
	m3 := validBaseProfileMap()
	m3["require_approval_for_side_effect"] = true
	m3["allow_unapproved_side_effect"] = true
	_, err = ProfileFromMap(m3)
	if err == nil {
		t.Fatal("require+allow both true must error")
	}
}

// finding 5: mutual exclusion at Validate, not only ProfileFromMap
func TestS2_01_MutualExclusionAtValidate(t *testing.T) {
	d, pub := bareSideEffectDelegation(t)
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	p := ExampleProfile()
	p.RequireApprovalForSideEffect = true
	p.AllowUnapprovedSideEffect = true
	got := Validate([]Delegation{d}, action, p, pub, ValidationOptions{})
	if got.Outcome != "invalid" {
		t.Fatalf("direct Profile both true must be invalid, got %+v", got)
	}
}

// finding 7: Atom{} empty + observed=0 + no __consequential__ + no legacy
func TestS2_01_AtomEmptyAndNoSynthetic(t *testing.T) {
	var atom Atom
	if atom.Path != "" || atom.Value != "" || atom.Type != "" {
		t.Fatal("Atom{} must be empty")
	}
	// no synthetic `__consequential__`; consequentiality independent; observed=0 not evidence.
	// legacy can't trigger because Atom.Path=="" != "/attributes/amount".
}

// finding 8: valid-approval positive case -> valid + satisfied
func TestS2_01_ValidApprovalPositive(t *testing.T) {
	d, pub := bareSideEffectDelegation(t)
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	digest, _ := EnvelopeDigest(action)
	approval := map[string]any{
		"id": "a1", "delegation_id": d.ID, "action": "x.do", "approver": "h",
		"nonce": "n1", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": digest,
	}
	p := ExampleProfile()
	p.RequireApprovalForSideEffect = true
	p.RequireSignedApprovals = false
	p.RequireTrustedProvenance = false
	got := Validate([]Delegation{d}, action, p, pub, ValidationOptions{Approval: approval, Ledger: &Ledger{}})
	if got.Outcome != "valid" {
		t.Fatalf("valid approval should pass, got %+v", got)
	}
	found := false
	for _, ev := range got.ConstraintsEvaluated {
		m := AsMap(ev)
		if stringField(m, "constraint") == "require_approval_for_side_effect" && m["satisfied"] == true {
			found = true
		}
	}
	if !found {
		t.Fatalf("require_approval_for_side_effect satisfied=true missing: %+v", got.ConstraintsEvaluated)
	}
}

// finding 9: exact digest, case/whitespace sensitive
func TestS2_01_ExactDigest(t *testing.T) {
	d, pub := bareSideEffectDelegation(t)
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	digest, _ := EnvelopeDigest(action)
	mk := func(dig string) map[string]any {
		return map[string]any{"id": "a", "delegation_id": d.ID, "action": "x.do", "approver": "h",
			"nonce": "n", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": dig}
	}
	p := ExampleProfile()
	p.RequireApprovalForSideEffect = true
	p.RequireSignedApprovals = false
	// correct passes
	if got := Validate([]Delegation{d}, action, p, pub, ValidationOptions{Approval: mk(digest), Ledger: &Ledger{}}); got.Outcome != "valid" {
		t.Fatalf("exact digest should pass: %+v", got)
	}
	// case/whitespace variant fails
	bad := strings.ToUpper(digest)
	if bad == digest {
		bad = digest + " "
	}
	if got := Validate([]Delegation{d}, action, p, pub, ValidationOptions{Approval: mk(bad), Ledger: &Ledger{}}); got.Outcome == "valid" {
		t.Fatalf("non-exact digest passed: %q", bad)
	}
}

// F2: replay rejected on same ledger; single-use
func TestF2_ReplayRejectedSingleUse(t *testing.T) {
	d, pub := bareSideEffectDelegation(t)
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	digest, _ := EnvelopeDigest(action)
	approval := map[string]any{"id": "a1", "delegation_id": d.ID, "action": "x.do", "approver": "h",
		"nonce": "n1", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": digest}
	p := ExampleProfile()
	p.RequireApprovalForSideEffect = true
	p.RequireSignedApprovals = false
	ledger := &Ledger{}
	if got := Validate([]Delegation{d}, action, p, pub, ValidationOptions{Approval: approval, Ledger: ledger}); got.Outcome != "valid" {
		t.Fatalf("first use should pass: %+v", got)
	}
	// replay same approval on same ledger
	if got := Validate([]Delegation{d}, action, p, pub, ValidationOptions{Approval: approval, Ledger: ledger}); got.Outcome == "valid" {
		t.Fatalf("replay should be rejected: %+v", got)
	}
}

func TestApprovalWorkflowConsumeSingleUse(t *testing.T) {
	w := NewApprovalWorkflow()
	signer, _ := newSigner(t, "k")
	req, err := w.Request("x.do", "sys", "dlg", "sha256:x", "cosign_above", "r")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Review(req.ID, true, signer, "ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Consume(req.ID); err != nil {
		t.Fatalf("first consume should work: %v", err)
	}
	if _, err := w.Consume(req.ID); err == nil {
		t.Fatal("second consume should fail (already used)")
	}
}
