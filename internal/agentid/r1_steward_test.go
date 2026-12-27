package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// R1 slice (a): the steward report turns observed registry drift, new
// tools, and mandate expiry into one owner-facing report — the weekly
// change drill's first step (no hand-assembled JSON archaeology).
func TestStewardReportWeeklyChange(t *testing.T) {
	dir := t.TempDir()
	regs := `[
  {"harness_id":"h","server":"s","tool_name":"T","schema_digest":"sha256:aaa","manifest_digest":"m1","effect_class":"read","stage":"read","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-20T00:00:00Z"},
  {"harness_id":"h","server":"s","tool_name":"T","schema_digest":"sha256:bbb","manifest_digest":"m2","effect_class":"read","stage":"read","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"},
  {"harness_id":"h","server":"s","tool_name":"U","schema_digest":"sha256:ccc","manifest_digest":"m3","effect_class":"write","stage":"side_effect","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"}
]`
	if err := os.WriteFile(filepath.Join(dir, "registrations.json"), []byte(regs), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewRegistrationStore(dir)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	mandate := &Mandate{ExpiresAt: "2026-12-01T00:00:00Z", RecertifyEvery: "720h", Version: 3}
	report := BuildStewardReport(store, []ToolMapping{{Name: "T"}}, mandate, now)
	if len(report.Drifted) != 1 || report.Drifted[0].ToolName != "T" {
		t.Fatalf("drifted = %+v, want one entry for T", report.Drifted)
	}
	if report.Drifted[0].ActiveSchemaDigest != "sha256:aaa" || report.Drifted[0].DriftedSchemaDigest != "sha256:bbb" {
		t.Fatalf("drift digests wrong: %+v", report.Drifted[0])
	}
	if len(report.NewTools) != 1 || report.NewTools[0].ToolName != "U" {
		t.Fatalf("new tools = %+v, want U only", report.NewTools)
	}
	if !report.MandateExpired {
		t.Fatal("past ExpiresAt must report MandateExpired=true")
	}
	if report.RecertifyEvery != "720h" || report.MandateVersion != 3 {
		t.Fatalf("mandate fields not carried: %+v", report)
	}
	if !strings.Contains(report.GeneratedAt, "2026-12-27") {
		t.Fatalf("GeneratedAt = %q, want injected now", report.GeneratedAt)
	}
}
