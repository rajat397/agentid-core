package agentid

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// R6/D-16 falsifier: with a fake clock past shadow expiry and no
// reload and no call, the expiry check writes the trial report;
// before expiry it writes nothing.
func TestShadowReportOnTimePassage(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "shadow-report.json")
	now := time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC)
	w := &MCPWrapper{config: MCPWrapperConfig{
		Mode: OperatorModeShadow, ShadowReportPath: reportPath,
		ShadowExpiresAt: "2026-12-27T12:00:00Z",
		Now:             func() time.Time { return now },
	}}
	if writeShadowReportOnExpiry(w, io.Discard, false) {
		t.Fatal("report must not be written before expiry")
	}
	if _, err := os.Stat(reportPath); !os.IsNotExist(err) {
		t.Fatalf("report file must not exist before expiry (stat err=%v)", err)
	}
	now = time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	if !writeShadowReportOnExpiry(w, io.Discard, false) {
		t.Fatal("report must be written after expiry passage")
	}
	if _, err := os.Stat(reportPath); err != nil {
		t.Fatalf("report file missing after expiry: %v", err)
	}
	// Already-written reports are not rewritten by later ticks.
	if writeShadowReportOnExpiry(w, io.Discard, true) {
		t.Fatal("already-written expiry report must not rewrite")
	}
}

// P3-8: the timer goroutine itself writes the report on time passage
// (not only the factored check helper).
func TestShadowExpiryTimerGoroutine(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "shadow-report.json")
	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	w := &MCPWrapper{config: MCPWrapperConfig{
		Mode: OperatorModeShadow, ShadowReportPath: reportPath,
		ShadowExpiresAt: "2026-12-27T12:00:00Z",
		Now:             func() time.Time { return now },
	}}
	oldInterval := shadowTimerInterval
	shadowTimerInterval = 10 * time.Millisecond
	defer func() { shadowTimerInterval = oldInterval }()
	startShadowExpiryTimer(w, io.Discard)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(reportPath); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("timer goroutine did not write report after expiry")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
