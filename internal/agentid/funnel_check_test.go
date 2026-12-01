package agentid

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The download funnel is shell, not Go. This test pins its contract: the
// funnel check exists and is executable, the installer honors its documented
// environment hooks, and the release workflow only invokes scripts that
// exist — so the funnel cannot rot while docs claim it works.
func TestFunnelScriptsHonorContract(t *testing.T) {
	repoRoot := repoRoot(t)
	funnel := filepath.Join(repoRoot, "scripts", "funnel-check.sh")
	info, err := os.Stat(funnel)
	if err != nil {
		t.Fatalf("funnel check missing: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		t.Fatal("funnel check is not executable")
	}
	install, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"AGENTID_VERSION", "AGENTID_RELEASE_BASE", "INSTALL_DIR",
		"cosign verify-blob", "sha256sum --check",
	} {
		if !strings.Contains(string(install), want) {
			t.Fatalf("installer no longer honors %q", want)
		}
	}
	workflow, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	// Both single-line `run: bash scripts/...` steps and commands embedded
	// in multiline `run: |` blocks must reference scripts that exist.
	scriptRef := regexp.MustCompile(`bash (scripts/[A-Za-z0-9_./-]+\.sh)`)
	inBlock := false
	checked := 0
	for _, raw := range strings.Split(string(workflow), "\n") {
		line := strings.TrimSpace(raw)
		var scope string
		switch {
		case strings.HasPrefix(line, "run: bash scripts/"):
			scope, inBlock = line, false
		case line == "run: |" || line == "run: >":
			inBlock = true
		case inBlock:
			if raw == "" || (raw[0] != ' ' && raw[0] != '\t') {
				inBlock = false
			} else {
				scope = line
			}
		}
		for _, m := range scriptRef.FindAllSubmatch([]byte(scope), -1) {
			checked++
			if _, err := os.Stat(filepath.Join(repoRoot, string(m[1]))); err != nil {
				t.Fatalf("release workflow invokes missing %s", m[1])
			}
		}
	}
	if checked == 0 {
		t.Fatal("release workflow check matched no scripts")
	}
}
