package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSOC2ReadinessEvidenceExistsAndClaimsNoCert(t *testing.T) {
	repoRoot := repoRoot(t)
	p := filepath.Join(repoRoot, "docs", "reference", "soc2-readiness.md")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("SOC2 readiness evidence missing: %v", err)
	}
	for _, needle := range []string{
		"access control", "change management", "incident", "vendor", "release approval",
		"not a SOC 2", "no certificate", "no audit",
	} {
		if !strings.Contains(strings.ToLower(string(data)), strings.ToLower(needle)) {
			t.Fatalf("readiness evidence missing %q", needle)
		}
	}
}
