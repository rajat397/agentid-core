package agentid

import "testing"

func TestF2_DurableAtomicSingleUse(t *testing.T) {
	d, pub := bareSideEffectDelegation(t)
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	digest, _ := EnvelopeDigest(action)
	approval := map[string]any{"id": "a1", "delegation_id": d.ID, "action": "x.do", "approver": "h",
		"nonce": "n1", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": digest}
	p := ExampleProfile()
	p.RequireApprovalForSideEffect = true
	p.RequireSignedApprovals = false

	dir := t.TempDir()
	l1 := &Ledger{ApprovalStoreDir: dir}
	// first use consumes
	if got := Validate([]Delegation{d}, action, p, pub, ValidationOptions{Approval: approval, Ledger: l1}); got.Outcome != "valid" {
		t.Fatalf("first use: %+v", got)
	}
	// replay same ledger
	if got := Validate([]Delegation{d}, action, p, pub, ValidationOptions{Approval: approval, Ledger: l1}); got.Outcome == "valid" {
		t.Fatal("replay same ledger allowed")
	}
	// "restart": new in-memory ledger, same durable dir -> replay rejected
	l2 := &Ledger{ApprovalStoreDir: dir}
	if got := Validate([]Delegation{d}, action, p, pub, ValidationOptions{Approval: approval, Ledger: l2}); got.Outcome == "valid" {
		t.Fatal("durable restart replay allowed")
	}
}

func TestF2_ConsumeApprovalAtomic(t *testing.T) {
	dir := t.TempDir()
	l := &Ledger{ApprovalStoreDir: dir}
	if !l.ConsumeApproval("k") {
		t.Fatal("first consume false")
	}
	if l.ConsumeApproval("k") {
		t.Fatal("second consume true (replay)")
	}
	// fresh instance same dir
	l2 := &Ledger{ApprovalStoreDir: dir}
	if l2.ConsumeApproval("k") {
		t.Fatal("fresh instance replay true")
	}
}
