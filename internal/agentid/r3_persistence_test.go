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
