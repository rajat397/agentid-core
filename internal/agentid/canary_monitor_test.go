package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func monitorSetup(t *testing.T, promotedOffset, canaryUntilOffset time.Duration, deny bool) (sinkDir, mandatePath string) {
	t.Helper()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	sinkDir = t.TempDir()
	wrapper := sinkTestWrapper(t, downstream.URL, sinkDir)
	if deny {
		// Over-cap purchase (max_amount 2000 in fixture delegation).
		wrapper.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "purchase", "arguments": map[string]any{"amount": "5000.00", "currency": "USD"}},
		})
	} else {
		sinkCall(t, wrapper)
	}
	// Anchor the window to the receipts actually minted above: promotedAt
	// is first-receipt + promotedOffset, canaryUntil is last-receipt +
	// canaryUntilOffset (negative offsets end the window before now).
	ledger, err := LoadLedgerFromSinkDir(sinkDir)
	if err != nil || len(ledger.Receipts) == 0 {
		t.Fatalf("load sink: %v", err)
	}
	first, _ := time.Parse(timeLayout, ledger.Receipts[0].IssuedAt)
	last, _ := time.Parse(timeLayout, ledger.Receipts[len(ledger.Receipts)-1].IssuedAt)
	mandate := Mandate{
		AgentID:   "support-refund-agent",
		Principal: map[string]any{"type": "human", "id": "acme-support"},
		ExpiresAt: "2030-01-01T00:00:00Z",
		Promoted: &PromotionRecord{
			Stage:       "approved-writes",
			Approver:    "alice@acme",
			PromotedAt:  first.Add(promotedOffset).Format(timeLayout),
			CanaryUntil: last.Add(canaryUntilOffset).Format(timeLayout),
			Receipts:    2,
		},
	}
	data, _ := json.Marshal(mandate)
	mandatePath = filepath.Join(t.TempDir(), "promoted.json")
	if err := os.WriteFile(mandatePath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return sinkDir, mandatePath
}

func TestCanaryMonitorPassAndBreach(t *testing.T) {
	// Pass: window elapsed (canaryUntil = last receipt time), allowed.
	sinkDir, mandatePath := monitorSetup(t, -2*time.Hour, 0, false)
	stdout, errOut, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath)
	if code != 0 {
		t.Fatalf("pass case exit=%d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "canary: pass") {
		t.Fatalf("missing pass verdict:\n%s", stdout)
	}
	// Breach: window elapsed, canary receipts all denied.
	sinkDir2, mandatePath2 := monitorSetup(t, -2*time.Hour, 0, true)
	stdout, errOut, code = runCLI(t, "receipts", "monitor", "--sink", sinkDir2, "--mandate", mandatePath2)
	if code != 3 {
		t.Fatalf("breach case exit=%d want 3 stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "canary: breach") {
		t.Fatalf("missing breach verdict:\n%s", stdout)
	}
}

func TestCanaryMonitorPendingAndNoRecord(t *testing.T) {
	// Pending: canary window still open.
	sinkDir, mandatePath := monitorSetup(t, -1*time.Hour, 1*time.Hour, false)
	stdout, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath)
	if code != 2 {
		t.Fatalf("pending case exit=%d want 2 stdout=%s", code, stdout)
	}
	if !strings.Contains(stdout, "canary: pending") {
		t.Fatalf("missing pending verdict:\n%s", stdout)
	}
	// No promotion record → usage-class refusal (2).
	plain := filepath.Join(t.TempDir(), "plain.json")
	if err := os.WriteFile(plain, []byte(`{"agent_id":"x","principal":{"type":"human","id":"u"},"allow":{"systems":["s"]},"expires_at":"2030-01-01T00:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", plain); code != 2 {
		t.Fatalf("no-record exit=%d want 2", code)
	}
}

func TestCanaryMonitorAutoRollback(t *testing.T) {
	prevBytes := []byte(`{"agent_id":"support-refund-agent","principal":{"type":"human","id":"acme-support"},"allow":{"systems":["billing"]},"expires_at":"2030-01-01T00:00:00Z"}` + "\n")
	writePrev := func() string {
		p := filepath.Join(t.TempDir(), "previous.json")
		if err := os.WriteFile(p, prevBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Breach + rollback flags → previous bytes restored to out, exit 3.
	sinkDir, mandatePath := monitorSetup(t, -2*time.Hour, 0, true)
	{
		prev := writePrev()
		out := filepath.Join(t.TempDir(), "active.json")
		stdout, errOut, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", prev, "--out", out)
		if code != 3 {
			t.Fatalf("rollback breach exit=%d want 3 stdout=%s stderr=%s", code, stdout, errOut)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatalf("rollback out missing: %v", err)
		}
		if string(got) != string(prevBytes) {
			t.Fatalf("rolled back bytes = %s want previous mandate bytes", got)
		}
		if !strings.Contains(stdout, "rollback: restored") {
			t.Fatalf("missing rollback line:\n%s", stdout)
		}
	}
	// Pass + flags → nothing written, exit 0.
	sinkDirPass, mandatePass := monitorSetup(t, -2*time.Hour, 0, false)
	{
		prev := writePrev()
		out := filepath.Join(t.TempDir(), "active.json")
		_, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDirPass, "--mandate", mandatePass, "--rollback-to", prev, "--out", out)
		if code != 0 {
			t.Fatalf("pass exit=%d want 0", code)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("pass case wrote rollback out (stat err=%v)", err)
		}
	}
	// Pending + flags → nothing written, exit 2.
	sinkDirPend, mandatePend := monitorSetup(t, -1*time.Hour, 1*time.Hour, false)
	{
		prev := writePrev()
		out := filepath.Join(t.TempDir(), "active.json")
		_, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDirPend, "--mandate", mandatePend, "--rollback-to", prev, "--out", out)
		if code != 2 {
			t.Fatalf("pending exit=%d want 2", code)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("pending case wrote rollback out (stat err=%v)", err)
		}
	}
	// Only one of the pair → usage error 2. out aliasing mandate or
	// previous → usage error 2 (never clobber the evaluated record).
	{
		prev := writePrev()
		out := filepath.Join(t.TempDir(), "active.json")
		if _, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", prev); code != 2 {
			t.Fatalf("rollback-to alone exit=%d want 2", code)
		}
		if _, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--out", out); code != 2 {
			t.Fatalf("out alone exit=%d want 2", code)
		}
		if _, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", prev, "--out", mandatePath); code != 2 {
			t.Fatalf("out==mandate exit=%d want 2", code)
		}
		if _, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", prev, "--out", prev); code != 2 {
			t.Fatalf("out==previous exit=%d want 2", code)
		}
	}
}

func TestCanaryMonitorRollbackPathAliasing(t *testing.T) {
	sinkDir, mandatePath := monitorSetup(t, -2*time.Hour, 0, true)
	prevDir := t.TempDir()
	prev := filepath.Join(prevDir, "previous.json")
	if err := os.WriteFile(prev, []byte(`{"agent_id":"support-refund-agent","principal":{"type":"human","id":"acme-support"},"allow":{"systems":["billing"]},"expires_at":"2030-01-01T00:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Relative spelling of the mandate as --out must be refused (2).
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relMandate, err := filepath.Rel(cwd, mandatePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", prev, "--out", relMandate); code != 2 {
		t.Fatalf("relative --out==mandate exit=%d want 2", code)
	}
	// Symlink --out pointing at the mandate must be refused (2).
	linkToMandate := filepath.Join(prevDir, "link-to-mandate.json")
	if err := os.Symlink(mandatePath, linkToMandate); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", prev, "--out", linkToMandate); code != 2 {
		t.Fatalf("symlink --out==mandate exit=%d want 2", code)
	}
	// Symlink --out pointing at the previous mandate must be refused (2).
	linkToPrev := filepath.Join(prevDir, "link-to-prev.json")
	if err := os.Symlink(prev, linkToPrev); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", prev, "--out", linkToPrev); code != 2 {
		t.Fatalf("symlink --out==previous exit=%d want 2", code)
	}
}

func TestCanaryMonitorRollbackFailurePreservesBreach(t *testing.T) {
	sinkDir, mandatePath := monitorSetup(t, -2*time.Hour, 0, true)
	dir := t.TempDir()
	garbagePrev := filepath.Join(dir, "garbage.json")
	if err := os.WriteFile(garbagePrev, []byte("not a mandate"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "active.json")
	if err := os.WriteFile(out, []byte("keep-me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, errOut, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", garbagePrev, "--out", out)
	if code != 3 {
		t.Fatalf("breach+bad-prev exit=%d want 3 stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "canary: breach") {
		t.Fatalf("missing breach verdict:\n%s", stdout)
	}
	if !strings.Contains(errOut, "rollback: FAILED") {
		t.Fatalf("missing rollback failure report:\n%s", errOut)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep-me\n" {
		t.Fatalf("active file clobbered on failed restore: %q", got)
	}
	// Missing previous file: still breach exit 3, nothing written.
	missingOut := filepath.Join(dir, "active2.json")
	_, errOut, code = runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", filepath.Join(dir, "nope.json"), "--out", missingOut)
	if code != 3 {
		t.Fatalf("breach+missing-prev exit=%d want 3 stderr=%s", code, errOut)
	}
	if !strings.Contains(errOut, "rollback: FAILED") {
		t.Fatalf("missing rollback failure report (missing prev):\n%s", errOut)
	}
	if _, err := os.Stat(missingOut); !os.IsNotExist(err) {
		t.Fatalf("missing-prev case wrote out (stat err=%v)", err)
	}
}

func TestCanaryMonitorRollbackPreservesActiveMode(t *testing.T) {
	sinkDir, mandatePath := monitorSetup(t, -2*time.Hour, 0, true)
	dir := t.TempDir()
	prev := filepath.Join(dir, "previous.json")
	if err := os.WriteFile(prev, []byte(`{"agent_id":"support-refund-agent","principal":{"type":"human","id":"acme-support"},"allow":{"systems":["billing"]},"expires_at":"2030-01-01T00:00:00Z"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "active.json")
	if err := os.WriteFile(out, []byte("old-active\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(out, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", prev, "--out", out); code != 3 {
		t.Fatalf("breach rollback exit=%d want 3", code)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("restored mode = %v, want pre-existing 0600 preserved", info.Mode().Perm())
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "support-refund-agent") {
		t.Fatalf("restored content = %q", got)
	}
	// Fresh out path (no pre-existing file) → 0644 default.
	out2 := filepath.Join(dir, "fresh.json")
	if _, _, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", mandatePath, "--rollback-to", prev, "--out", out2); code != 3 {
		t.Fatalf("breach rollback exit=%d want 3", code)
	}
	info2, err := os.Stat(out2)
	if err != nil {
		t.Fatal(err)
	}
	if info2.Mode().Perm() != 0o644 {
		t.Fatalf("fresh restored mode = %v, want 0644", info2.Mode().Perm())
	}
}
