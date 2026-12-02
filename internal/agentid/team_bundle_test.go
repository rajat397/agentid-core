package agentid

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The T1 team bundle is one installable unit: a signed-or-local binary, a
// multi-tool config template, reference adapters, a runbook and a manifest.
// This test builds it from the local tree (no external module dependencies;
// offline in the tested environment) and proves it
// installs and verifies: binary runs, checksums verify, and the validator
// fails closed on the unfilled template.
func TestTeamBundleInstallsAndVerifies(t *testing.T) {
	repoRoot := repoRoot(t)
	script := filepath.Join(repoRoot, "scripts", "team-bundle.sh")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("team bundle script missing: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		t.Fatal("team bundle script is not executable")
	}
	work := t.TempDir()
	binPath := filepath.Join(work, "agentid")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	build := exec.Command("go", "build", "-o", binPath, "./cmd/agentid")
	build.Dir = repoRoot
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build agentid: %v %s", err, out)
	}
	outDir := filepath.Join(work, "bundle")
	cmd := exec.Command("bash", script, "--binary", binPath, outDir)
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("team-bundle: %v %s", err, out)
	}
	for _, want := range []string{
		"bin/agentid",
		"config/mcp.example.json",
		"adapters/manifest.example.json",
		"docs/RUNBOOK.md",
		"docs/reference/licensing.md",
		"docs/reference/mcp-wrapper.md",
		"docs/reference/operator-acceptance.md",
		"docs/reference/key-chain.md",
		"docs/reference/otel-evidence.md",
		"docs/reference/health-check-evidence.md",
		"SHA256SUMS",
	} {
		if _, err := os.Stat(filepath.Join(outDir, want)); err != nil {
			t.Fatalf("bundle missing %s: %v", want, err)
		}
	}
	agentid := filepath.Join(outDir, "bin", "agentid")
	if runtime.GOOS == "windows" {
		agentid += ".exe"
	}
	version := exec.Command(agentid, "version")
	vout, err := version.CombinedOutput()
	if err != nil || !strings.Contains(string(vout), "agentid") {
		t.Fatalf("bundled binary does not report version: %v %s", err, vout)
	}
	runbook, err := os.ReadFile(filepath.Join(outDir, "docs", "RUNBOOK.md"))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(vout))
	if len(fields) < 2 || !strings.HasPrefix(string(runbook), "# agentid T1 team bundle ("+fields[1]+")") {
		t.Fatalf("runbook version stamp does not match bundled binary: %s vs %s", string(runbook)[:min(80, len(runbook))], vout)
	}
	if strings.Contains(string(runbook), "--mode shadow") {
		t.Fatal("runbook still advertises the nonexistent --mode flag")
	}
	if strings.Contains(string(runbook), "Rotation automation ships") {
		t.Fatal("runbook still claims rotation automation ships in T1")
	}
	for _, want := range []string{
		"`\"mode\": \"shadow\"` in your `config/mcp.json`",
		"the CLI has no `--mode` flag",
		"`docs/reference/licensing.md`",
		"`docs/reference/mcp-wrapper.md`",
		"`docs/reference/operator-acceptance.md`",
		"`docs/reference/key-chain.md`",
		"`docs/reference/otel-evidence.md`",
		"`docs/reference/health-check-evidence.md`",
		"```bash",
	} {
		if !strings.Contains(string(runbook), want) {
			t.Fatalf("generated runbook lost literal %q:\n%s", want, runbook)
		}
	}
	sums := exec.Command("sha256sum", "-c", "SHA256SUMS")
	sums.Dir = outDir
	if out, err := sums.CombinedOutput(); err != nil {
		t.Fatalf("bundle manifest does not verify: %v %s", err, out)
	}
	check := exec.Command(agentid, "config", "check", "config/mcp.example.json")
	check.Dir = outDir
	out, err := check.CombinedOutput()
	if err == nil {
		t.Fatalf("validator accepted the unfilled template: %s", out)
	}
	if code, ok := err.(*exec.ExitError); !ok || code.ExitCode() != 2 {
		t.Fatalf("validator did not fail closed (want exit 2): %v %s", err, out)
	}
}
