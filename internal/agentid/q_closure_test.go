package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQ1Q9ClosedInIndex(t *testing.T) {
	repoRoot := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(repoRoot, "docs", "reference", "open-questions-closure.md"))
	if err != nil {
		t.Fatal(err)
	}
	low := strings.ToLower(string(data))
	for i := 1; i <= 9; i++ {
		q := "q" + string(rune('0'+i))
		if !strings.Contains(low, "| "+q+" |") {
			t.Fatalf("closure index missing %s", q)
		}
	}
	if !strings.Contains(low, "no open architectural question blocks") {
		t.Fatal("closure index lacks done statement")
	}
}
