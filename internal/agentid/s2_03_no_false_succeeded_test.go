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
	if status == "succeeded" {
		t.Fatalf("receipt must not claim succeeded before downstream; got %q", status)
	}
	if rec.Decision["result"] != "allowed" {
		t.Fatalf("authorization allowed should stay allowed, not executed; got %+v", rec.Decision)
	}
}
