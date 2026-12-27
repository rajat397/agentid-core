package agentid

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// R9 slice (a): drift + expired mandate + recert-due become named-role
// alert events from data the gate already records.
func TestDoctorAlertsFireOnDriftExpiryRecert(t *testing.T) {
	dir := t.TempDir()
	regs := `[
  {"harness_id":"h","server":"s","tool_name":"T","schema_digest":"sha256:aaa","manifest_digest":"m1","effect_class":"read","stage":"read","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-20T00:00:00Z"},
  {"harness_id":"h","server":"s","tool_name":"T","schema_digest":"sha256:bbb","manifest_digest":"m2","effect_class":"read","stage":"read","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"}
]`
	if err := os.WriteFile(filepath.Join(dir, "registrations.json"), []byte(regs), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	report := BuildStewardReport(NewRegistrationStore(dir), nil,
		&Mandate{ExpiresAt: "2026-12-01T00:00:00Z", Version: 2}, now)
	events := ComputeAlerts(report, true, "policy-owner", now)
	kinds := map[string]bool{}
	for _, e := range events {
		kinds[e.Kind] = true
		if e.Role != "policy-owner" {
			t.Fatalf("alert role = %q, want policy-owner: %+v", e.Role, e)
		}
		if e.EvidenceDigest == "" {
			t.Fatalf("alert missing evidence digest: %+v", e)
		}
	}
	for _, want := range []string{"tool_drift", "mandate_expired", "recertification_due"} {
		if !kinds[want] {
			t.Fatalf("missing alert kind %q in %+v", want, events)
		}
	}
	// Quiet state: no signals -> no events.
	quiet := StewardReport{SchemaVersion: 1}
	if got := ComputeAlerts(quiet, false, "policy-owner", now); len(got) != 0 {
		t.Fatalf("quiet state must emit no alerts, got %+v", got)
	}
}
