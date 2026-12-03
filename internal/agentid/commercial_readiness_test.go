package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommercialReadinessDocsRecorded(t *testing.T) {
	repoRoot := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(repoRoot, "docs", "reference", "commercial-readiness.md"))
	if err != nil {
		t.Fatalf("readiness doc missing: %v", err)
	}
	for _, n := range []string{
		"T31", "T32", "T33", "T35", "T36", "T38", "T39", "T41", "T42",
		"production environment", "pricing hypothesis", "no telemetry", "no outreach", "deferred",
	} {
		if !strings.Contains(strings.ToLower(string(data)), strings.ToLower(n)) {
			t.Fatalf("readiness doc missing %q", n)
		}
	}
}
