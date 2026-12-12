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
	// "restart" same dir: the consumed request itself persists, and the
	// durable used-key still rejects any replay of its id.
	w2 := NewDurableApprovalWorkflow(dir)
	got, err := w2.Get(req.ID)
	if err != nil {
		t.Fatalf("request lost across restart: %v", err)
	}
	if got.Status != "used" {
		t.Fatalf("persisted status = %q, want used", got.Status)
	}
	if _, err := w2.Consume(req.ID); err == nil {
		t.Fatalf("restart replay must fail, got nil")
	}
	if w2.durable.ConsumeKey("approval_request_id:" + req.ID) {
		t.Fatal("durable marker lost across restart")
	}
	// New requests after restart get fresh, non-colliding ids.
	req2, err := w2.Request("x.do", "sys", "dlg", "sha256:x", "cosign_above", "r")
	if err != nil {
		t.Fatal(err)
	}
	if req2.ID == req.ID {
		t.Fatalf("id collided across restart: %q", req2.ID)
	}
	if _, err := w2.Review(req2.ID, true, dev, "ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Consume(req2.ID); err != nil {
		t.Fatalf("consume fresh request after restart: %v", err)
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

func TestMarkApprovalUsedDurableRestart(t *testing.T) {
	dir := t.TempDir()
	l1 := &Ledger{ApprovalStoreDir: dir}
	if !l1.MarkApprovalUsed("k") {
		t.Fatal("first mark should be true")
	}
	l2 := &Ledger{ApprovalStoreDir: dir}
	if l2.MarkApprovalUsed("k") {
		t.Fatal("restart replay mark should be false")
	}
}
