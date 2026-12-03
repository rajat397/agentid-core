package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestT26T28ScopeCutsRecorded(t *testing.T) {
	repoRoot := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(repoRoot, "docs", "reference", "scope-cuts-g6-g8.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"T26", "T28", "authority assertion", "intent", "SBOM", "deferred", "reason"} {
		if !strings.Contains(strings.ToLower(string(data)), strings.ToLower(n)) {
			t.Fatalf("scope cut missing %q", n)
		}
	}
}
