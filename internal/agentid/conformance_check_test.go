package agentid

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The conformance reports are buyer-facing credibility: every AISVS row must
// carry a real status, every `partial` must cite implemented code AND its
// explicit gap, and every NIST tenet must point at shipped behavior.
// Boilerplate-only partials fail this test.
func TestConformanceMatricesAreComplete(t *testing.T) {
	repoRoot := repoRoot(t)
	aisvs, err := os.ReadFile(filepath.Join(repoRoot, "docs", "reference", "aisvs-1.0-conformance.md"))
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile(`(?m)^\| (\d+\.\d+\.\d+) \| (.*) \| ([123]) \| (absent|partial|implemented) \| (.*) \|$`)
	matches := row.FindAllStringSubmatch(string(aisvs), -1)
	if len(matches) != 191 {
		t.Fatalf("AISVS matrix has %d rows, want 191", len(matches))
	}
	for _, m := range matches {
		id, status, evidence := string(m[1]), string(m[4]), string(m[5])
		if status == "partial" {
			// 10.1.1 is the only row whose implementation lives in
			// automation rather than the gate; every other partial must
			// cite the gate itself.
			if id == "10.1.1" {
				if !strings.Contains(evidence, "scripts/") {
					t.Errorf("row %s partial without automation reference: %s", id, evidence)
				}
			} else if !strings.Contains(evidence, "internal/agentid/") {
				t.Errorf("row %s partial without code reference: %s", id, evidence)
			}
			if !strings.Contains(evidence, "Gap:") {
				t.Errorf("row %s partial without explicit Gap: %s", id, evidence)
			}
		}
		if strings.TrimSpace(evidence) == "" {
			t.Errorf("row %s has empty evidence", id)
		}
	}
	tenets, err := os.ReadFile(filepath.Join(repoRoot, "docs", "reference", "standards-conformance.md"))
	if err != nil {
		t.Fatal(err)
	}
	tenetRow := regexp.MustCompile(`(?m)^\| ([0-9]+) \| ([^|]+) \| (implemented|partial|absent) \| ([^|]*) \|$`)
	tenetMatches := tenetRow.FindAllStringSubmatch(string(tenets), -1)
	if len(tenetMatches) != 10 {
		t.Fatalf("NIST tenets table has %d rows, want 10", len(tenetMatches))
	}
	for _, m := range tenetMatches {
		if !strings.Contains(string(m[4]), "internal/agentid/") {
			t.Errorf("tenet %s lacks a code reference: %s", m[1], m[4])
		}
		if strings.Contains(string(m[4]), "scripts/") {
			t.Errorf("tenet %s cites automation instead of the gate: %s", m[1], m[4])
		}
	}
}
