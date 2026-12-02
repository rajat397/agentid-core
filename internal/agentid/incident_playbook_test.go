package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIncidentPlaybookCoversRequiredScenarios(t *testing.T) {
	repoRoot := repoRoot(t)
	playbookPath := filepath.Join(repoRoot, "docs", "runbooks", "incident-playbook.md")
	data, err := os.ReadFile(playbookPath)
	if err != nil {
		t.Fatalf("playbook missing: %v", err)
	}
	body := string(data)
	for _, heading := range []string{
		"Deny storm",
		"Key compromise",
		"Anchor gap",
		"Failed upgrade",
	} {
		if !strings.Contains(body, heading) {
			t.Fatalf("playbook missing section %q", heading)
		}
	}
	for _, needle := range []string{
		"agentid_decisions_total",
		"agentid_anchor_gaps",
		"healthz",
		"verify-anchor --file",
		"--ledger",
		"agentid rotate --dir",
		"/v1/keys",
		"evidence verify",
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("playbook missing required signal/command %q", needle)
		}
	}
	if strings.Contains(body, "verify-anchor --head") {
		t.Fatal("playbook contains invented verify-anchor --head flag")
	}
	// Must be linked from support docs so on-call can find it without vendor.
	supportCandidates := []string{
		filepath.Join(repoRoot, "SECURITY.md"),
		filepath.Join(repoRoot, "README.md"),
		filepath.Join(repoRoot, "docs", "reference", "README.md"),
	}
	linked := false
	for _, p := range supportCandidates {
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), "incident-playbook") {
			linked = true
			break
		}
	}
	if !linked {
		t.Fatal("playbook not linked from support docs (SECURITY.md/README.md)")
	}
}
