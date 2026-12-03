package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReproducibleBuildExperimentRecorded(t *testing.T) {
	repoRoot := repoRoot(t)
	script := filepath.Join(repoRoot, "scripts", "reproducible-build.sh")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("experiment script missing: %v", err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatal("experiment script not executable")
	}
	record := filepath.Join(repoRoot, "docs", "reference", "reproducible-build-evidence.md")
	data, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("experiment record missing: %v", err)
	}
	for _, needle := range []string{"PASS", "digest", "Go version", "honest", "not bit-identical"} {
		if !strings.Contains(string(data), needle) {
			t.Fatalf("record missing %q", needle)
		}
	}
}
