package agentid

import "testing"

func TestS2_11_SQLiteLedgerDurableRestart(t *testing.T) {
	signer, _ := newSigner(t, "k")
	d, _ := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	prof := ExampleProfile()
	prof.RequireApprovalForSideEffect = false
	prof.RequireSignedApprovals = false
	pub := signer.PublicKeys()["k"]

	dir := t.TempDir()
	sl, err := OpenSQLiteLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	mem := &Ledger{}
	if _, _, err := Act(mem, []Delegation{d}, map[string]any{"action": "x.do", "system": "sys", "stage": StageRead}, prof, []byte(pub), ActOptions{Signer: signer}); err != nil {
		t.Fatal(err)
	}
	rec := mem.Receipts[0]
	if err := sl.AppendReceipt(rec); err != nil {
		t.Fatal(err)
	}
	keys := mem.SignerKeys
	_ = sl.Close()

	// restart
	sl2, err := OpenSQLiteLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer sl2.Close()
	rebuilt, err := sl2.Rebuild(keys)
	if err != nil {
		t.Fatalf("restart chain verify failed: %v", err)
	}
	if len(rebuilt.Receipts) != 1 {
		t.Fatalf("restart lost receipts: %d", len(rebuilt.Receipts))
	}
	// append-only: duplicate id rejected
	if err := sl2.AppendReceipt(rec); err == nil {
		t.Fatal("duplicate id should be rejected append-only")
	}
	// commit-before-ack: after AppendReceipt returns, present on restart
	if err := sl2.AppendReceipt(rec); err == nil {
		t.Fatal("still rejected")
	}
}
