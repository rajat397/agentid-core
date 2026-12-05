package agentid

import "testing"

func TestMarkApprovalUsedReturnsBool(t *testing.T) {
	l := &Ledger{}
	if !l.MarkApprovalUsed("k") {
		t.Fatal("first should be true")
	}
	if l.MarkApprovalUsed("k") {
		t.Fatal("replay should be false")
	}
}

func TestDurableApprovalWorkflowRestart(t *testing.T) {
	dir := t.TempDir()
	dev, _ := newSigner(t, "k")
	w := NewDurableApprovalWorkflow(dir)
	req, err := w.Request("x.do", "sys", "dlg", "sha256:x", "cosign_above", "r")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Review(req.ID, true, dev, "ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Consume(req.ID); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	// "restart" same dir; request not reconstructed => can't consume unknown;
	// durable key already used on disk.
	w2 := NewDurableApprovalWorkflow(dir)
	if _, err := w2.Request("x.do", "sys", "dlg", "sha256:x", "cosign_above", "r"); err != nil {
		t.Fatal(err)
	}
	// find id again and try consume unknown id path rejects; replay key file exists.
	if _, err := w2.Consume(req.ID); err == nil {
		t.Fatal("restart replay consume should fail")
	}
}

func TestDurableApprovalStoreConsumeKey(t *testing.T) {
	dir := t.TempDir()
	s := NewDurableApprovalStore(dir)
	if !s.ConsumeKey("a") {
		t.Fatal("first")
	}
	if s.ConsumeKey("a") {
		t.Fatal("replay")
	}
	if !s.Used("a") {
		t.Fatal("used not seen")
	}
	if NewDurableApprovalStore(dir).ConsumeKey("a") {
		t.Fatal("fresh instance replay")
	}
}
