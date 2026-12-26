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

// P21-R05 per-variant falsifiers: each confusable/variant spelling in its
// own fixture file must trip its named rule (unmasked attribution).
func TestP21HomoglyphVariantsPerRule(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	run("git", "init", "-q")
	run("git", "config", "user.email", "t@example.com")
	run("git", "config", "user.name", "t")
	root := repoRootForClaimsTest(t)
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"check-claims.sh", "check-limitations.sh", "require-limitations-update.sh"} {
		data, err := os.ReadFile(filepath.Join(root, "scripts", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "scripts", name), data, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "docs"), 0755); err != nil {
		t.Fatal(err)
	}
	limitations, err := os.ReadFile(filepath.Join(root, "docs", "LIMITATIONS.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "LIMITATIONS.md"), limitations, 0644); err != nil {
		t.Fatal(err)
	}
	fixtures := map[string]string{
		"doc-r1-zerowidth.md":   "this product is certi\u200bfied secure\n",
		"doc-r1-cyrillic.md":    "\u0441ertified product tier\n",
		"doc-r1-plural.md":      "we hold certifications for this\n",
		"doc-r2-soc2hyphen.md":  "SOC-2 compliant operations\n",
		"doc-r2-soctype2.md":    "SOC Type II attested\n",
		"doc-r4-underscore.md":  "tamper_proof storage layer\n",
		"doc-r4-fullwidth.md":   "\uff54\uff41\uff4d\uff50\uff45\uff52\uff0d\uff50\uff52\uff4f\uff4f\uff46 storage\n",
		"doc-r5-trustedby.md":   "trusted-by 500+ companies worldwide\n",
		"doc-r7-slsalevel.md":   "SLSA-Level 2 achieved\n",
		"doc-r1-certifiable.md": "our certifiable offering\n",
		"doc-r2-nbsp.md":        "SOC\u00a02 compliant ops\n",
	}
	for name, content := range fixtures {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run("git", "add", "-A")
	run("git", "commit", "-qm", "gate scripts and fixtures")
	script := filepath.Join(dir, "scripts", "check-claims.sh")
	cmd := exec.Command("bash", script)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("variant battery passed gate:\n%s", out)
	}
	for file := range fixtures {
		if !strings.Contains(string(out), file) {
			t.Fatalf("variant fixture %s not attributed in gate output:\n%s", file, out)
		}
	}
	for _, rule := range []string{"FAIL: R1", "FAIL: R2", "FAIL: R4", "FAIL: R5", "FAIL: R7"} {
		if !strings.Contains(string(out), rule) {
			t.Fatalf("expected %s in gate output:\n%s", rule, out)
		}
	}
}

// P21-R05: perl absence fails closed (no PASS emitted).
func TestP21PerlAbsenceFailsClosed(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	run("git", "init", "-q")
	run("git", "config", "user.email", "t@example.com")
	run("git", "config", "user.name", "t")
	root := repoRootForClaimsTest(t)
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"check-claims.sh", "check-limitations.sh", "require-limitations-update.sh"} {
		data, err := os.ReadFile(filepath.Join(root, "scripts", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "scripts", name), data, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "docs"), 0755); err != nil {
		t.Fatal(err)
	}
	limitations, err := os.ReadFile(filepath.Join(root, "docs", "LIMITATIONS.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "LIMITATIONS.md"), limitations, 0644); err != nil {
		t.Fatal(err)
	}
	run("git", "add", "-A")
	run("git", "commit", "-qm", "gate scripts")
	shimDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(shimDir, 0755); err != nil {
		t.Fatal(err)
	}
	shim := "#!/bin/sh\nexit 1\n"
	if err := os.WriteFile(filepath.Join(shimDir, "perl"), []byte(shim), 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(dir, "scripts", "check-claims.sh"))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("perl-absent gate passed:\n%s", out)
	}
	if strings.Contains(string(out), "ALL CLAIMS GATES PASSED") {
		t.Fatalf("perl-absent gate printed PASS:\n%s", out)
	}
}
