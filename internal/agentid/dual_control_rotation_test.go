package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func operatorKeys(t *testing.T, dir, name string) string {
	t.Helper()
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+".pem")
	if err := os.WriteFile(path, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDualControlRotationRequestApprove(t *testing.T) {
	dir := t.TempDir()
	keysDir := filepath.Join(dir, "keys")
	if err := RotateLocalKeys(keysDir, 3600); err != nil {
		t.Fatal(err)
	}
	aliceKey := operatorKeys(t, dir, "alice")
	bobKey := operatorKeys(t, dir, "bob")
	requestPath := filepath.Join(dir, "rotation-request.json")

	if _, _, code := runCLI(t, "rotate", "request", "--dir", keysDir, "--key", aliceKey, "--operator", "alice@acme", "--reason", "scheduled", "--overlap", "3600", "--out", requestPath); code != 0 {
		t.Fatalf("rotate request exit %d", code)
	}
	// A request alone never rotates.
	report, err := RotationStatus(keysDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Retired) != 0 {
		t.Fatal("request performed a rotation")
	}
	// Same operator (by name) cannot approve.
	if _, _, code := runCLI(t, "rotate", "approve", "--dir", keysDir, "--request", requestPath, "--key", bobKey, "--operator", "alice@acme"); code != 1 {
		t.Fatalf("same-name approval exit=%d want 1", code)
	}
	// Same key under another name cannot approve either.
	if _, _, code := runCLI(t, "rotate", "approve", "--dir", keysDir, "--request", requestPath, "--key", aliceKey, "--operator", "bob@acme"); code != 1 {
		t.Fatalf("same-key approval exit=%d want 1", code)
	}
	// Distinct operator and key approve; rotation happens once.
	if _, _, code := runCLI(t, "rotate", "approve", "--dir", keysDir, "--request", requestPath, "--key", bobKey, "--operator", "bob@acme"); code != 0 {
		t.Fatalf("rotate approve exit %d", code)
	}
	report, err = RotationStatus(keysDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Retired) != 1 || !report.Retired[0].RecordVerified {
		t.Fatalf("rotation record not verified: %+v", report.Retired)
	}
	// The same approved request cannot rotate again.
	if _, _, code := runCLI(t, "rotate", "approve", "--dir", keysDir, "--request", requestPath, "--key", bobKey, "--operator", "bob@acme"); code != 1 {
		t.Fatalf("replayed approval exit=%d want 1", code)
	}
	// Dual-control metadata is recorded with both signatures verified.
	data, err := os.ReadFile(filepath.Join(keysDir, "retired", report.Retired[0].Kid+".rotation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	dual := AsMap(record["dual_control"])
	if stringField(dual, "requested_by") != "alice@acme" || stringField(dual, "approved_by") != "bob@acme" {
		t.Fatalf("dual control metadata = %v", dual)
	}
}

func TestDualControlTamperedRequestRefused(t *testing.T) {
	dir := t.TempDir()
	keysDir := filepath.Join(dir, "keys")
	if err := RotateLocalKeys(keysDir, 3600); err != nil {
		t.Fatal(err)
	}
	aliceKey := operatorKeys(t, dir, "alice")
	bobKey := operatorKeys(t, dir, "bob")
	requestPath := filepath.Join(dir, "rotation-request.json")
	if _, _, code := runCLI(t, "rotate", "request", "--dir", keysDir, "--key", aliceKey, "--operator", "alice@acme", "--out", requestPath); code != 0 {
		t.Fatalf("rotate request exit %d", code)
	}
	data, err := os.ReadFile(requestPath)
	if err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	if err := json.Unmarshal(data, &request); err != nil {
		t.Fatal(err)
	}
	request["reason"] = "tampered"
	tampered, _ := json.Marshal(request)
	if err := os.WriteFile(requestPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "rotate", "approve", "--dir", keysDir, "--request", requestPath, "--key", bobKey, "--operator", "bob@acme"); code != 1 {
		t.Fatalf("tampered request approval exit=%d want 1", code)
	}
}

func TestDualControlStaleRequestRefused(t *testing.T) {
	dir := t.TempDir()
	keysDir := filepath.Join(dir, "keys")
	if err := RotateLocalKeys(keysDir, 3600); err != nil {
		t.Fatal(err)
	}
	aliceKey := operatorKeys(t, dir, "alice")
	bobKey := operatorKeys(t, dir, "bob")
	requestPath := filepath.Join(dir, "rotation-request.json")
	if _, _, code := runCLI(t, "rotate", "request", "--dir", keysDir, "--key", aliceKey, "--operator", "alice@acme", "--out", requestPath); code != 0 {
		t.Fatalf("rotate request exit %d", code)
	}
	// Rotate out from under the request: it now names a retired kid.
	if err := RotateLocalKeys(keysDir, 3600); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "rotate", "approve", "--dir", keysDir, "--request", requestPath, "--key", bobKey, "--operator", "bob@acme"); code != 1 {
		t.Fatalf("stale request approval exit=%d want 1", code)
	}
}
