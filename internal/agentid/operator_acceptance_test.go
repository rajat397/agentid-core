package agentid

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The operator acceptance gate is a script + runbook a stranger runs from a
// fresh clone. This test pins the contract: the script exists, is
// executable, and only invokes CLI verbs this binary actually registers, so
// the runbook cannot drift from the shipped CLI.
func TestOperatorAcceptanceScriptMatchesCLI(t *testing.T) {
	repoRoot := repoRoot(t)
	script := filepath.Join(repoRoot, "scripts", "operator-acceptance.sh")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("operator acceptance script missing: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		t.Fatal("operator acceptance script is not executable")
	}
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	verbs := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:agentid|"?\$[{]?BIN[}]?"?)\s+([a-z-]+)`).FindAllSubmatch(body, -1) {
		verbs[string(m[1])] = true
	}
	// Pin the expected gate verbs, not just validity: dropping a gate must
	// turn this test red.
	for _, want := range []string{"version", "quickstart", "evidence", "verify-signed", "config"} {
		if !verbs[want] {
			t.Fatalf("acceptance script no longer exercises %q", want)
		}
	}
	// Six gates, six PASS markers; weakening or deleting a gate must fail.
	if n := strings.Count(string(body), "\npass \""); n != 6 {
		t.Fatalf("acceptance script has %d PASS gates, want 6", n)
	}
	cli, err := os.ReadFile(filepath.Join(repoRoot, "internal", "agentid", "cli.go"))
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]bool{}
	for _, m := range regexp.MustCompile(`case\s+"([a-z-]+)":`).FindAllSubmatch(cli, -1) {
		registered[string(m[1])] = true
	}
	for verb := range verbs {
		if !registered[verb] {
			t.Fatalf("acceptance script invokes unregistered verb %q", verb)
		}
	}
	runbook := filepath.Join(repoRoot, "docs", "reference", "operator-acceptance.md")
	if _, err := os.Stat(runbook); err != nil {
		t.Fatalf("operator acceptance runbook missing: %v", err)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skip("not inside a git checkout")
	}
	return strings.TrimSpace(string(out))
}
