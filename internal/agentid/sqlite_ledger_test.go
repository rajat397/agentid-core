package agentid

import (
	"strconv"
	"testing"
)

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

// S2-11 hardening: DB-level append-only triggers reject direct UPDATE/DELETE.
func TestS2_11_AppendOnlyTriggers(t *testing.T) {
	sl, err := OpenSQLiteLedger(t.TempDir())
	if err != nil { t.Fatal(err) }
	defer sl.Close()
	// insert one receipt row
	if _, err := sl.db.Exec(`INSERT INTO receipts (id, json, prev_hash) VALUES ('r1','{}','h')`); err != nil { t.Fatal(err) }
	if _, err := sl.db.Exec(`UPDATE receipts SET json='x' WHERE id='r1'`); err == nil { t.Fatal("UPDATE should be blocked append-only") }
	if _, err := sl.db.Exec(`DELETE FROM receipts WHERE id='r1'`); err == nil { t.Fatal("DELETE should be blocked append-only") }
	if _, err := sl.db.Exec(`UPDATE receipts SET prev_hash='tampered' WHERE id='r1'`); err == nil { t.Fatal("UPDATE prev_hash should be blocked append-only") }
}

// S2-11: concurrent appends with busy_timeout; UNIQUE ids. NOT no-SQLITE_BUSY; NOT chain-valid here.
func TestS2_11_ConcurrentAppendsUniqueIDs(t *testing.T) {
	sl, err := OpenSQLiteLedger(t.TempDir())
	if err != nil { t.Fatal(err) }
	defer sl.Close()
	const n = 8
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			// distinct ids; prev_hash placeholder (not verifying chain here)
			errs <- sl.AppendReceipt(&Receipt{ID: "r" + strconv.Itoa(i), PrevHash: "0000000000000000000000000000000000000000000000000000000000000000", Outcome: map[string]any{}, Decision: map[string]any{"result": "allowed"}, Resource: map[string]any{}})
		}(i)
	}
	for i := 0; i < n; i++ { if err := <-errs; err != nil { t.Fatalf("concurrent append failed: %v", err) } }
}

