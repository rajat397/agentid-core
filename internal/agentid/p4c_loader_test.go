package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP4CLoaderRequiresLifecycleTrustedKeys(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	path := filepath.Join(out, "mcp.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["kill_switch_dir"] = filepath.Join(t.TempDir(), "kills")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = LoadMCPWrapper(path)
	if err == nil {
		t.Fatal("loader accepted lifecycle store without lifecycle_trusted_keys")
	}
	if !strings.Contains(err.Error(), "lifecycle_trusted_keys") {
		t.Fatalf("error should name lifecycle_trusted_keys, got: %v", err)
	}
}

// P4-C (adversarial P2/F11): compile stamps lifecycle directories and pinned
// trusted keys into mcp.json, refuses dirs without pins, and the result loads.
func TestP4CCompileStampsLifecycleConfig(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	dir := t.TempDir()
	signer, _ := newSigner(t, "p4c_compile_lifecycle")
	keysData, err := json.Marshal(signer.PublicKeys())
	if err != nil {
		t.Fatal(err)
	}
	keysPath := filepath.Join(dir, "lifecycle-keys.json")
	if err := os.WriteFile(keysPath, keysData, 0o600); err != nil {
		t.Fatal(err)
	}
	ksDir := filepath.Join(dir, "kills")
	out := filepath.Join(dir, "out")
	if stdout, stderr, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--out", out, "--kill-switch-dir", ksDir, "--lifecycle-trusted-keys", keysPath); code != 0 {
		t.Fatalf("compile exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	doc := readMCPJSON(t, out)
	if stringValue(doc["kill_switch_dir"]) != ksDir {
		t.Fatalf("kill_switch_dir not stamped: %v", doc["kill_switch_dir"])
	}
	if stringValue(doc["lifecycle_trusted_keys"]) != keysPath {
		t.Fatalf("lifecycle_trusted_keys not stamped: %v", doc["lifecycle_trusted_keys"])
	}
	if _, err := LoadMCPWrapper(filepath.Join(out, "mcp.json")); err != nil {
		t.Fatalf("compiled lifecycle config does not load: %v", err)
	}

	out2 := filepath.Join(dir, "out2")
	if _, _, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--out", out2, "--kill-switch-dir", ksDir); code == 0 {
		t.Fatal("compile accepted lifecycle directory without lifecycle_trusted_keys")
	}
}
