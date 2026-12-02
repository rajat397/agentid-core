package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradeDrillAndRollbackChecklist(t *testing.T) {
	repoRoot := repoRoot(t)
	drillPath := filepath.Join(repoRoot, "scripts", "upgrade-drill.sh")
	info, err := os.Stat(drillPath)
	if err != nil {
		t.Fatalf("drill missing: %v", err)
	}
	if info.Mode()&0111 == 0 {
		t.Fatal("drill not executable")
	}
	releasesPath := filepath.Join(repoRoot, "docs", "reference", "releases.md")
	data, err := os.ReadFile(releasesPath)
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	for _, needle := range []string{
		"Rollback",
		"verified digest",
		"upgrade-drill",
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("releases.md missing rollback guidance %q", needle)
		}
	}
}
