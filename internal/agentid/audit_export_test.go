package agentid

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditExportBundleAndKeyDirectoryOffline(t *testing.T) {
	dir := t.TempDir()
	if err := ExportAuditBundle(dir); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(dir, "evidence-bundle.json")
	if _, err := os.Stat(bundlePath); err != nil {
		t.Fatalf("bundle missing: %v", err)
	}
	keyDir := filepath.Join(dir, "signer-keys")
	entries, err := os.ReadDir(keyDir)
	if err != nil {
		t.Fatalf("signer-key directory missing: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("signer-key directory empty")
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("public key material should be 0644: %s mode %v", e.Name(), info.Mode())
		}
	}
	// Bundle verifies offline from directory only.
	ok, problems := VerifyEvidenceBundleFile(bundlePath)
	if !ok || len(problems) > 0 {
		t.Fatalf("exported bundle not verifiable offline: %v", problems)
	}
	runbook := filepath.Join(dir, "AUDIT.md")
	if _, err := os.Stat(runbook); err != nil {
		t.Fatalf("audit runbook missing: %v", err)
	}
}
