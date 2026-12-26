package agentid

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// P21-R05 adversarial: homoglyph spellings of banned vocabulary are
// caught by the claims gate (Unicode hyphen folding + zero-width strip).
func TestP21HomoglyphGate(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) error {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return nil
	}
	run("git", "init", "-q")
	run("git", "config", "user.email", "t@example.com")
	run("git", "config", "user.name", "t")
	// Homoglyph/variant battery: U+2011 hyphen, zero-width inside token,
	// Cyrillic lookalike, plural certifications, SOC-2 hyphen form,
	// trusted-by-<number>, bare SLSA Level.
	content := "our storage is tamper\u2011proof\n" +
		"this is certi\u200bfied stuff\n" +
		"\u0441ertified product\n" +
		"we hold certifications for this\n" +
		"SOC-2 compliant operations\n" +
		"trusted by 500+ companies\n" +
		"SLSA Level two achieved\n"
	if err := os.WriteFile(filepath.Join(dir, "doc.md"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	run("git", "add", "doc.md")
	run("git", "commit", "-qm", "fixture")
	// The gate roots itself at its own repo; run a copy inside the fixture repo.
	root := repoRootForClaimsTest(t)
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"check-claims.sh", "check-limitations.sh"} {
		data, err := os.ReadFile(filepath.Join(root, "scripts", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "scripts", name), data, 0755); err != nil {
			t.Fatal(err)
		}
	}
	limitations, err := os.ReadFile(filepath.Join(root, "docs", "LIMITATIONS.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "docs"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "LIMITATIONS.md"), limitations, 0644); err != nil {
		t.Fatal(err)
	}
	run("git", "add", "-A")
	run("git", "commit", "-qm", "gate scripts")
	script := filepath.Join(dir, "scripts", "check-claims.sh")
	cmd := exec.Command("bash", script)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("homoglyph claims passed gate:\n%s", out)
	}
	for _, rule := range []string{"FAIL: R1", "FAIL: R2", "FAIL: R4", "FAIL: R5", "FAIL: R7"} {
		if !strings.Contains(string(out), rule) {
			t.Fatalf("expected %s failure for variant battery, got:\n%s", rule, out)
		}
	}
}

func repoRootForClaimsTest(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// internal/agentid -> repo root is two levels up.
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}
