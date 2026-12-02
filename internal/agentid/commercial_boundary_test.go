package agentid

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommercialBoundaryEnforced(t *testing.T) {
	repoRoot := repoRoot(t)
	ciPath := filepath.Join(repoRoot, ".github", "workflows", "ci.yml")
	ciData, err := os.ReadFile(ciPath)
	if err != nil {
		t.Fatalf("ci workflow missing: %v", err)
	}
	if !strings.Contains(string(ciData), "check-commercial-boundary") {
		t.Fatal("CI does not enforce commercial boundary (missing check-commercial-boundary step)")
	}
	scriptPath := filepath.Join(repoRoot, "scripts", "check-commercial-boundary.sh")
	if info, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("boundary script missing: %v", err)
	} else if info.Mode()&0111 == 0 {
		t.Fatal("boundary script not executable")
	}
	cmd := exec.Command("bash", scriptPath)
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("boundary check failed: %v %s", err, out)
	}
	// No core file should import the private enterprise module.
	files, err := filepath.Glob(filepath.Join(repoRoot, "internal", "agentid", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if filepath.Base(f) == "commercial_boundary_test.go" {
			continue
		}
		data, _ := os.ReadFile(f)
		if strings.Contains(string(data), "agentid-enterprise") {
			t.Fatalf("core file imports private enterprise module: %s", f)
		}
	}
}
