package agentid

import (
	"os"
	"path/filepath"
	"testing"
)

// R3 slice (a): when a durable store is configured, a persistence
// failure must fail the operation closed instead of proceeding
// in-memory only (previously the error was swallowed).
func TestApprovalPersistFailureFailsClosed(t *testing.T) {
	// Store dir points at a regular file: every open fails.
	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := NewDurableApprovalWorkflow(filePath)
	if _, err := w.Request("x.do", "sys", "dlg", "sha256:x", "cosign_above", "r"); err == nil {
		t.Fatal("Request with broken durable store must fail closed, got nil")
	}
}

func TestApprovalReviewPersistFailureFailsClosed(t *testing.T) {
	dir := t.TempDir()
	dev, _ := newSigner(t, "k")
	w := NewDurableApprovalWorkflow(dir)
	req, err := w.Request("x.do", "sys", "dlg", "sha256:x", "cosign_above", "r")
	if err != nil {
		t.Fatal(err)
	}
	// Break the store after creation: review must not approve in-memory only.
	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.durable = NewDurableApprovalStore(filePath)
	if _, err := w.Review(req.ID, true, dev, "ok"); err == nil {
		t.Fatal("Review with broken durable store must fail closed, got nil")
	}
}

// R3 slice (b) / D-19: workflow consume + replay-key consume must be
// atomic on the durable store — a replay-key failure must not burn the
// workflow approval.
func TestApprovalConsumeAtomicOnReplayFailure(t *testing.T) {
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
	// Pre-burn the replay key in the durable store (concurrent consumer).
	if !w.durable.ConsumeKey("rk:atomic") {
		t.Fatal("pre-burn failed")
	}
	if err := w.ConsumeWithKeys(req.ID, []string{"rk:atomic"}); err == nil {
		t.Fatal("ConsumeWithKeys with burned replay key must fail")
	}
	got, err := w.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "approved" {
		t.Fatalf("workflow approval burned by replay failure: status=%q, want approved", got.Status)
	}
	// Reusable once: fresh keys succeed exactly once.
	if err := w.ConsumeWithKeys(req.ID, []string{"rk:fresh"}); err != nil {
		t.Fatalf("retry with fresh keys: %v", err)
	}
	if err := w.ConsumeWithKeys(req.ID, []string{"rk:fresh2"}); err == nil {
		t.Fatal("second consume must fail")
	}
}

// F3: a failed Review persistence must roll back in-memory mutation —
// status/approvals unchanged, request still pending and retryable.
func TestApprovalReviewPersistFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	dev, _ := newSigner(t, "k3")
	w := NewDurableApprovalWorkflow(dir)
	req, err := w.Request("x.do", "sys", "dlg", "sha256:x", "cosign_above", "r")
	if err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.durable = NewDurableApprovalStore(filePath)
	if _, err := w.Review(req.ID, true, dev, "ok"); err == nil {
		t.Fatal("approve with broken store must fail")
	}
	got, err := w.Get(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "pending" || got.Approval != nil {
		t.Fatalf("approve mutation not rolled back: status=%q approval=%v", got.Status, got.Approval)
	}
	if _, err := w.Review(req.ID, false, dev, "no"); err == nil {
		t.Fatal("reject with broken store must fail")
	}
	got, _ = w.Get(req.ID)
	if got.Status != "pending" {
		t.Fatalf("reject mutation not rolled back: status=%q", got.Status)
	}
	// Dual-first rollback: no partial approval may remain.
	w.durable = NewDurableApprovalWorkflow(dir).durable
	req2, err := w.Request("y.do", "sys", "dlg", "sha256:y", "dual", "r")
	if err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	w.requests[req2.ID].Dual = true
	w.mu.Unlock()
	w.durable = NewDurableApprovalStore(filePath)
	if _, err := w.Review(req2.ID, true, dev, "first"); err == nil {
		t.Fatal("dual-first with broken store must fail")
	}
	got2, _ := w.Get(req2.ID)
	if got2.Status != "pending" || len(got2.Approvals) != 0 {
		t.Fatalf("dual-first mutation not rolled back: status=%q approvals=%d", got2.Status, len(got2.Approvals))
	}
}

// N2: dual-final rollback — a failed second approval leaves the first
// approval intact and the request pending (not approved, not wedged).
func TestApprovalDualFinalPersistFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	dev1, _ := newSigner(t, "dual1")
	dev2, _ := newSigner(t, "dual2")
	w := NewDurableApprovalWorkflow(dir)
	req, err := w.Request("z.do", "sys", "dlg", "sha256:z", "dual", "r")
	if err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	w.requests[req.ID].Dual = true
	w.mu.Unlock()
	if _, err := w.Review(req.ID, true, dev1, "first"); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.durable = NewDurableApprovalStore(filePath)
	if _, err := w.Review(req.ID, true, dev2, "second"); err == nil {
		t.Fatal("dual-final with broken store must fail")
	}
	got, _ := w.Get(req.ID)
	if got.Status != "pending" || len(got.Approvals) != 1 || got.Approval != nil {
		t.Fatalf("dual-final rollback wrong: status=%q approvals=%d approval=%v", got.Status, len(got.Approvals), got.Approval)
	}
}
