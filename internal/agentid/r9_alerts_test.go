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

// R9 slice (b): deny-spike over the sink tail fires only at/above an
// operator-supplied threshold; below it stays silent.
func TestDenySpikeThreshold(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	mk := func(denied, allowed int) *Ledger {
		l := &Ledger{}
		for i := 0; i < denied; i++ {
			l.Receipts = append(l.Receipts, &Receipt{Decision: map[string]any{"result": "denied"}})
		}
		for i := 0; i < allowed; i++ {
			l.Receipts = append(l.Receipts, &Receipt{Decision: map[string]any{"result": "allowed"}})
		}
		return l
	}
	if _, fired := DenySpikeEvent(mk(3, 7), 10, 5, "policy-owner", now); fired {
		t.Fatal("3 denied in tail of 10 must not fire at threshold 5")
	}
	event, fired := DenySpikeEvent(mk(5, 5), 10, 5, "policy-owner", now)
	if !fired || event.Kind != "deny_spike" {
		t.Fatalf("5 denied in tail of 10 must fire deny_spike: %+v fired=%v", event, fired)
	}
	if event.EvidenceDigest == "" || event.Role != "policy-owner" {
		t.Fatalf("spike event incomplete: %+v", event)
	}
	// Old denials outside the tail window do not count.
	l := mk(0, 5)
	for i := 0; i < 5; i++ {
		l.Receipts = append([]*Receipt{{Decision: map[string]any{"result": "denied"}}}, l.Receipts...)
	}
	if _, fired := DenySpikeEvent(l, 5, 5, "policy-owner", now); fired {
		t.Fatal("denials outside the tail window must not fire")
	}
	// Threshold 0 disables (operator choice not yet made).
	if _, fired := DenySpikeEvent(mk(9, 1), 10, 0, "policy-owner", now); fired {
		t.Fatal("threshold 0 must disable deny-spike")
	}
}
