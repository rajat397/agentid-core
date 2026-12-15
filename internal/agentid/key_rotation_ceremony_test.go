package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRotationCeremonyRecordsAndStatus(t *testing.T) {
	dir := t.TempDir()
	if err := RotateLocalKeys(dir, 3600); err != nil { // initial key
		t.Fatal(err)
	}
	if err := RotateLocalKeysWithRecord(dir, 3600, "alice@acme", "scheduled"); err != nil {
		t.Fatal(err)
	}
	report, err := RotationStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.CurrentKid == "" {
		t.Fatal("status has no current kid")
	}
	if len(report.Retired) != 1 {
		t.Fatalf("retired entries = %d, want 1", len(report.Retired))
	}
	retired := report.Retired[0]
	if !retired.RecordVerified {
		t.Fatalf("rotation record not verified: %s", retired.RecordError)
	}
	if retired.SuccessorKid != report.CurrentKid {
		t.Fatalf("successor %q != current %q", retired.SuccessorKid, report.CurrentKid)
	}
	if !retired.OverlapActive {
		t.Fatal("overlap window must be active right after rotation")
	}
	// The record carries the ceremony metadata.
	data, err := os.ReadFile(filepath.Join(dir, "retired", retired.Kid+".rotation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if stringField(record, "operator") != "alice@acme" || stringField(record, "reason") != "scheduled" {
		t.Fatalf("record metadata = %v", record)
	}
}

func TestRotationRecordTamperDetected(t *testing.T) {
	dir := t.TempDir()
	if err := RotateLocalKeys(dir, 3600); err != nil {
		t.Fatal(err)
	}
	if err := RotateLocalKeysWithRecord(dir, 3600, "alice@acme", "scheduled"); err != nil {
		t.Fatal(err)
	}
	report, err := RotationStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	recordPath := filepath.Join(dir, "retired", report.Retired[0].Kid+".rotation.json")
	data, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	record["operator"] = "mallory@evil"
	tampered, _ := json.Marshal(record)
	if err := os.WriteFile(recordPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	report, err = RotationStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Retired[0].RecordVerified {
		t.Fatal("tampered rotation record verified")
	}
	if report.Retired[0].RecordError == "" {
		t.Fatal("tampered record must report an error")
	}
}

func TestRotationOverlapExpiry(t *testing.T) {
	dir := t.TempDir()
	if err := RotateLocalKeys(dir, 3600); err != nil {
		t.Fatal(err)
	}
	if err := RotateLocalKeysWithRecord(dir, 3600, "alice@acme", "scheduled"); err != nil {
		t.Fatal(err)
	}
	report, err := RotationStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Retired[0].OverlapActive {
		t.Fatal("overlap must be active before expiry")
	}
	// Deterministic expiry: rewrite the recorded boundary into the past
	// instead of sleeping (the old 1s-overlap version flaked under load).
	expiryPath := filepath.Join(dir, "retired", report.Retired[0].Kid+".expires_at")
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	if err := os.WriteFile(expiryPath, []byte(past), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err = RotationStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Retired[0].OverlapActive {
		t.Fatal("overlap still active after expiry")
	}
	// Expired keys are not loaded for verification.
	signer, err := LoadRotatingSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(signer.PublicKeys()) != 1 {
		t.Fatalf("expired retired key still loaded: %d keys", len(signer.PublicKeys()))
	}
}

func TestRotateCLIStatus(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "rotate", "--dir", dir, "--overlap", "3600"); code != 0 {
		t.Fatalf("initial rotate exit %d", code)
	}
	if _, _, code := runCLI(t, "rotate", "--dir", dir, "--overlap", "3600", "--operator", "alice@acme", "--reason", "scheduled"); code != 0 {
		t.Fatalf("rotate exit %d", code)
	}
	stdout, _, code := runCLI(t, "rotate", "status", "--dir", dir)
	if code != 0 {
		t.Fatalf("rotate status exit %d", code)
	}
	for _, want := range []string{"current", "retired", "overlap active", "record verified"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("status output missing %q:\n%s", want, stdout)
		}
	}
}
