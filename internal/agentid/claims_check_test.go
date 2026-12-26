package agentid

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The claims register is the machine-checkable form of "what we must not
// claim". This test pins its contract: the register exists, the enforcement
// script exists and is executable, every rule ID in the script is defined in
// the register, and the one known borderline phrase is gone.
func TestClaimsRegisterMatchesEnforcement(t *testing.T) {
	repoRoot := repoRoot(t)
	register, err := os.ReadFile(filepath.Join(repoRoot, "docs", "reference", "claims-register.md"))
	if err != nil {
		t.Fatalf("claims register missing: %v", err)
	}
	scriptPath := filepath.Join(repoRoot, "scripts", "check-claims.sh")
	info, err := os.Stat(scriptPath)
	if err != nil {
		t.Fatalf("claims check script missing: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		t.Fatal("claims check script is not executable")
	}
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	ruleInDoc := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\| (R[0-9]+) \|`).FindAllSubmatch(register, -1) {
		ruleInDoc[string(m[1])] = true
	}
	if len(ruleInDoc) == 0 {
		t.Fatal("claims register defines no rules")
	}
	ruleInScript := map[string]bool{}
	for _, m := range regexp.MustCompile(`rule "(R[0-9]+)"`).FindAllSubmatch(script, -1) {
		ruleInScript[string(m[1])] = true
	}
	// R8/R9 are delegated/process rules: credit only on real invocation
	// lines (not mere mentions in allowlists/comments).
	if regexp.MustCompile(`(?m)^if bash .*check-limitations\.sh`).Match(script) {
		ruleInScript["R8"] = true
	}
	if strings.Contains(string(script), "[ ! -f scripts/require-limitations-update.sh ]") {
		ruleInScript["R9"] = true
	}
	for id := range ruleInScript {
		if !ruleInDoc[id] {
			t.Fatalf("script enforces %s with no register definition", id)
		}
	}
	for id := range ruleInDoc {
		if !ruleInScript[id] {
			t.Fatalf("register defines %s with no script enforcement", id)
		}
	}
	// The parity above is convention-locked: enforcement must stay a plain
	// `rule "Rn"` call per rule. If someone refactors the script to invoke
	// rules differently, this count breaks and forces a test update.
	if len(ruleInScript) != len(ruleInDoc) {
		t.Fatalf("rule count drift: script enforces %d, register defines %d", len(ruleInScript), len(ruleInDoc))
	}
	licensing, err := os.ReadFile(filepath.Join(repoRoot, "docs", "reference", "licensing.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(licensing)), "certified channels") {
		t.Fatal("licensing.md still uses the borderline phrase \"certified channels\"")
	}
}
