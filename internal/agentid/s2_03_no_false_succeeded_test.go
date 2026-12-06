package agentid

import "testing"

// S2-03: receipt must NOT claim `succeeded` before downstream confirms.
func TestS2_03_NoFalseSucceeded(t *testing.T) {
	signer, _ := newSigner(t, "k")
	d, _ := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	ledger := &Ledger{}
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageRead}
	pub := signer.PublicKeys()["k"]
	rec, _, err := Act(ledger, []Delegation{d}, action, ExampleProfile(), []byte(pub), ActOptions{Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	status, _ := rec.Outcome["status"].(string)
	if status != "allowed_pending" {
		t.Fatalf("exact first-slice status must be allowed_pending; got %q", status)
	}
	if status == "succeeded" || rec.Decision["result"] == "succeeded" {
		t.Fatalf("must not claim succeeded before downstream; got status=%q result=%v", status, rec.Decision["result"])
	}
	if rec.Decision["result"] != "allowed" {
		t.Fatalf("authorization allowed should stay allowed, not executed; got %+v", rec.Decision)
	}
	if _, ok := rec.Outcome["executed"]; ok {
		t.Fatalf("no executed field before downstream; got %+v", rec.Outcome)
	}
	if _, ok := rec.Outcome["downstream_status"]; ok {
		t.Fatalf("no downstream_status before downstream; got %+v", rec.Outcome)
	}
	if _, ok := rec.Outcome["agentid_mismatch"]; ok {
		t.Fatalf("agentid_mismatch must not be completed before reconciliation; got %+v", rec.Outcome)
	}
	if len(ledger.Receipts) != 1 {
		t.Fatalf("no second result receipt before downstream; got %d", len(ledger.Receipts))
	}
}
