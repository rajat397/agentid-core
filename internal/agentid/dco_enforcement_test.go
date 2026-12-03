package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDCOEnforcedInCI(t *testing.T) {
	repoRoot := repoRoot(t)
	ci := filepath.Join(repoRoot, ".github", "workflows", "ci.yml")
	data, err := os.ReadFile(ci)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "DCO") || !strings.Contains(strings.ToLower(string(data)), "signed-off-by") {
		t.Fatal("CI does not enforce DCO sign-off")
	}
	script := filepath.Join(repoRoot, "scripts", "check-dco.sh")
	if info, err := os.Stat(script); err != nil {
		t.Fatalf("DCO check script missing: %v", err)
	} else if info.Mode()&0o111 == 0 {
		t.Fatal("DCO check not executable")
	}
}
