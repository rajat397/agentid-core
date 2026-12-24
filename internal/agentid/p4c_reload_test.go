package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// P4-C (adversarial P1/F4): after a successful reload advances the status pin,
// an older list/token must still be refused (LC-E003) so revocations cannot be
// resurrected by reload-forward-then-replay.
func TestP4CReloadAdvancesStatusPin(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, dir)

	statusSigner, _ := newSigner(t, "p4c_reload_status")
	now := int(dateTimeNow().Unix())
	v2 := mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked}, now, 2)
	if err := w.RefreshStatus(v2, statusSigner.PublicKeys(), 300); err != nil {
		t.Fatalf("seed revocation pin refused: %v", err)
	}
	if w.statusVersion != 2 {
		t.Fatalf("pin = %d want 2", w.statusVersion)
	}

	writeStatusConfig := func(token string) {
		tokenPath := filepath.Join(dir, "status.jwt")
		if err := os.WriteFile(tokenPath, []byte(token), 0o644); err != nil {
			t.Fatal(err)
		}
		keysPath := filepath.Join(dir, "status-keys.json")
		keysJSON, _ := json.Marshal(statusSigner.PublicKeys())
		if err := os.WriteFile(keysPath, keysJSON, 0o644); err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(dir, "mcp.json")
		doc := readJSONDoc(t, configPath)
		doc["status_token"] = tokenPath
		doc["status_keys"] = keysPath
		writeJSONDoc(t, configPath, doc)
	}

	v3 := mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked, StatusRevoked}, now, 3)
	writeStatusConfig(v3)
	if err := w.Reload(); err != nil {
		t.Fatalf("reload to v3 refused: %v", err)
	}
	if w.statusVersion != 3 {
		t.Fatalf("reload did not advance serving pin: got %d want 3", w.statusVersion)
	}

	// Replay older v2 after forward reload must fail.
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 2) // same version as old pin, different content
	_ = v1
	v2Replay := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 2)
	writeStatusConfig(v2Replay)
	if err := w.Reload(); err == nil || !strings.Contains(err.Error(), "LC-E003") {
		t.Fatalf("reload replay to v2 accepted after v3: %v", err)
	}
	if w.statusVersion != 3 {
		t.Fatalf("serving pin regressed/changed after refused reload: %d", w.statusVersion)
	}
	if err := w.RefreshStatus(v2Replay, statusSigner.PublicKeys(), 300); err == nil || !strings.Contains(err.Error(), "LC-E003") {
		t.Fatalf("RefreshStatus replay to v2 accepted after v3 reload: %v", err)
	}
}
