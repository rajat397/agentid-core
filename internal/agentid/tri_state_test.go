package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTriStateSemanticsPinned(t *testing.T) {
	// Code-level: invalid dominates, indeterminate dominates absence of permit.
	valid := Decision{Outcome: "valid"}
	invalid := Decision{Outcome: "invalid"}
	indet := Decision{Outcome: "indeterminate"}
	if got := Combine([]Decision{valid, invalid, indet}); got.Outcome != "invalid" {
		t.Fatalf("invalid must dominate: %+v", got)
	}
	if got := Combine([]Decision{valid, indet}); got.Outcome != "indeterminate" {
		t.Fatalf("indeterminate must dominate valid: %+v", got)
	}
	repoRoot := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(repoRoot, "docs", "reference", "decision-semantics.md"))
	if err != nil {
		t.Fatalf("semantics doc missing: %v", err)
	}
	for _, n := range []string{"invalid", "indeterminate", "valid", "deny", "approval"} {
		if !strings.Contains(strings.ToLower(string(data)), n) {
			t.Fatalf("doc missing %q", n)
		}
	}
}
