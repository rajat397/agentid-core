package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePilotBundle(t *testing.T, kind string, tamper bool) string {
	t.Helper()
	dir := t.TempDir()
	artifact := []byte("pilot artifact bytes")
	name := "coverage.json"
	if err := os.WriteFile(filepath.Join(dir, name), artifact, 0o644); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + DigestSHA256(artifact)
	if tamper {
		digest = "sha256:" + strings.Repeat("0", 64)
	}
	manifest := PilotEvidenceManifest{
		SchemaVersion:   PilotEvidenceSchemaV1,
		BinaryVersion:   "v0.5.0",
		BinaryDigest:    "sha256:" + strings.Repeat("b", 64),
		ConfigDigest:    "sha256:" + strings.Repeat("c", 64),
		DeploymentShape: "single-host",
		Hosts:           1,
		EvidenceKind:    kind,
		Window:          PilotWindow{From: "2026-12-01T00:00:00Z", To: "2026-12-27T00:00:00Z"},
		Artifacts: []PilotArtifact{{
			Kind: "coverage", Path: name, SHA256: digest,
			Denominator: PilotDenominator{N: 100, Hosts: 1, Kind: kind},
		}},
		Claims: []PilotClaim{{Text: "deny rate measured", ArtifactDigests: []string{digest}}},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// R10 falsifier: synthetic bundles pass format but are reported
// synthetic; tampering and label/denominator mismatch fail.
func TestPilotEvidenceChecker(t *testing.T) {
	synthetic := CheckPilotBundle(writePilotBundle(t, "synthetic", false))
	if !synthetic.Valid || !synthetic.Synthetic {
		t.Fatalf("synthetic bundle verdict = %+v, want valid+synthetic", synthetic)
	}
	if verdict := CheckPilotBundle(writePilotBundle(t, "synthetic", true)); verdict.Valid {
		t.Fatalf("tampered artifact must fail: %+v", verdict)
	}
	// Production-labelled bundle carrying a synthetic artifact fails.
	dir := writePilotBundle(t, "production", false)
	manifestPath := filepath.Join(dir, "manifest.json")
	data, _ := os.ReadFile(manifestPath)
	var manifest PilotEvidenceManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Artifacts[0].Denominator.Kind = "synthetic"
	patched, _ := json.Marshal(manifest)
	if err := os.WriteFile(manifestPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if verdict := CheckPilotBundle(dir); verdict.Valid {
		t.Fatalf("label/denominator mismatch must fail: %+v", verdict)
	}
	// Missing denominator fails.
	dir2 := writePilotBundle(t, "production", false)
	data2, _ := os.ReadFile(filepath.Join(dir2, "manifest.json"))
	var m2 PilotEvidenceManifest
	if err := json.Unmarshal(data2, &m2); err != nil {
		t.Fatal(err)
	}
	m2.Artifacts[0].Denominator = PilotDenominator{}
	patched2, _ := json.Marshal(m2)
	if err := os.WriteFile(filepath.Join(dir2, "manifest.json"), patched2, 0o644); err != nil {
		t.Fatal(err)
	}
	if verdict := CheckPilotBundle(dir2); verdict.Valid {
		t.Fatalf("missing denominator must fail: %+v", verdict)
	}
}

// P3-10 falsifiers: escaping artifact paths and duplicate manifest
// keys fail the checker.
func TestPilotCheckerContainmentAndStrict(t *testing.T) {
	dir := writePilotBundle(t, "production", false)
	data, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	var manifest PilotEvidenceManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Artifacts[0].Path = "../outside.txt"
	patched, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if verdict := CheckPilotBundle(dir); verdict.Valid {
		t.Fatalf("path traversal artifact must fail: %+v", verdict)
	}
	// Duplicate keys are rejected by the strict decoder.
	dir2 := writePilotBundle(t, "production", false)
	raw := []byte(`{"schema_version":"agentid-pilot-evidence/v1","schema_version":"agentid-pilot-evidence/v1"}`)
	if err := os.WriteFile(filepath.Join(dir2, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if verdict := CheckPilotBundle(dir2); verdict.Valid {
		t.Fatalf("duplicate-key manifest must fail: %+v", verdict)
	}
}

// P3-7 falsifier: symlink escaping the bundle fails containment.
func TestPilotCheckerSymlinkContainment(t *testing.T) {
	dir := writePilotBundle(t, "production", false)
	outside := filepath.Join(t.TempDir(), "outside.json")
	content, err := os.ReadFile(filepath.Join(dir, "coverage.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, content, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	var manifest PilotEvidenceManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Artifacts[0].Path = "link.json"
	patched, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if verdict := CheckPilotBundle(dir); verdict.Valid {
		t.Fatalf("symlink-escaping artifact must fail: %+v", verdict)
	}
}
