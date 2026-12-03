package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestISOSelfGapRecordedWithoutCert(t *testing.T) {
	repoRoot := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(repoRoot, "docs", "reference", "iso-self-gap.md"))
	if err != nil {
		t.Fatal(err)
	}
	low := strings.ToLower(string(data))
	for _, needle := range []string{"iso 27001", "iso 42001", "annex a", "self-gap", "not certified", "no certificate", "gap"} {
		if !strings.Contains(low, needle) {
			t.Fatalf("ISO self-gap missing %q", needle)
		}
	}
}
