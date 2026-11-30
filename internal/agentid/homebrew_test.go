package agentid

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const homebrewDigestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const homebrewDigestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const homebrewDigestC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
const homebrewDigestD = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

func homebrewSums(entries ...string) string {
	return homebrewSumsForVersion("v0.1.0", entries...)
}

func homebrewSumsForVersion(version string, entries ...string) string {
	if len(entries) == 0 {
		entries = []string{
			homebrewDigestA + "  agentid_" + version + "_darwin_amd64",
			homebrewDigestB + "  agentid_" + version + "_darwin_arm64",
			homebrewDigestC + "  agentid_" + version + "_linux_amd64",
			homebrewDigestD + "  agentid_" + version + "_linux_arm64",
		}
	}
	return strings.Join(entries, "\n") + "\n"
}

func runFormulaGenerator(t *testing.T, version, sums string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	sumsPath := filepath.Join(dir, "SHA256SUMS")
	outPath := filepath.Join(dir, "agentid.rb")
	if err := os.WriteFile(sumsPath, []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "../../scripts/generate-homebrew-formula.sh", version, sumsPath, outPath)
	output, err := cmd.CombinedOutput()
	if err == nil {
		data, readErr := os.ReadFile(outPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return string(data), nil
	}
	return string(output), err
}

func TestGenerateHomebrewFormulaFromChecksums(t *testing.T) {
	formula, err := runFormulaGenerator(t, "v0.1.0", homebrewSums())
	if err != nil {
		t.Fatalf("generator failed: %v", err)
	}
	for _, want := range []string{
		"class Agentid < Formula",
		`version "v0.1.0"`,
		"agentid_v0.1.0_darwin_amd64",
		homebrewDigestA,
		"agentid_v0.1.0_darwin_arm64",
		homebrewDigestB,
		"agentid_v0.1.0_linux_amd64",
		homebrewDigestC,
		"agentid_v0.1.0_linux_arm64",
		homebrewDigestD,
	} {
		if !strings.Contains(formula, want) {
			t.Fatalf("formula missing %q", want)
		}
	}
	if strings.Contains(formula, "PLACEHOLDER") {
		t.Fatal("formula contains placeholder")
	}
}

func TestGenerateHomebrewFormulaUsesValidDSL(t *testing.T) {
	formula, err := runFormulaGenerator(t, "v0.1.0", homebrewSums())
	if err != nil {
		t.Fatalf("generator failed: %v", err)
	}
	for _, want := range []string{"on_macos do", "on_linux do", "on_intel do", "on_arm do"} {
		if !strings.Contains(formula, want) {
			t.Fatalf("formula missing DSL %q", want)
		}
	}
	for _, forbidden := range []string{"on_os", "on_arch", ":mac do"} {
		if strings.Contains(formula, forbidden) {
			t.Fatalf("formula contains invalid DSL %q", forbidden)
		}
	}
	counts := map[string]int{
		"on_macos do": strings.Count(formula, "on_macos do"),
		"on_linux do": strings.Count(formula, "on_linux do"),
		"on_intel do": strings.Count(formula, "on_intel do"),
		"on_arm do":   strings.Count(formula, "on_arm do"),
		"url ":        strings.Count(formula, "url "),
		"sha256 ":     strings.Count(formula, "sha256 "),
	}
	wantCounts := map[string]int{
		"on_macos do": 1, "on_linux do": 1, "on_intel do": 2, "on_arm do": 2, "url ": 4, "sha256 ": 4,
	}
	for token, want := range wantCounts {
		if counts[token] != want {
			t.Fatalf("formula has %d %q, want %d", counts[token], token, want)
		}
	}
}

func TestGenerateHomebrewFormulaPairsDigestsWithPlatforms(t *testing.T) {
	formula, err := runFormulaGenerator(t, "v0.1.0", homebrewSums())
	if err != nil {
		t.Fatalf("generator failed: %v", err)
	}
	pairs := map[string]string{
		"darwin_amd64": homebrewDigestA,
		"darwin_arm64": homebrewDigestB,
		"linux_amd64":  homebrewDigestC,
		"linux_arm64":  homebrewDigestD,
	}
	for platform, digest := range pairs {
		want := "      url \"https://github.com/rajat397/agentid-core/releases/download/v0.1.0/agentid_v0.1.0_" + platform + "\"\n      sha256 \"" + digest + "\""
		if !strings.Contains(formula, want) {
			t.Fatalf("formula missing exact url/sha256 pair for %s", platform)
		}
	}
}

func TestGenerateHomebrewFormulaAcceptsPrereleaseVersion(t *testing.T) {
	version := "v1.2.3-rc.1"
	formula, err := runFormulaGenerator(t, version, homebrewSumsForVersion(version))
	if err != nil {
		t.Fatalf("generator failed: %v", err)
	}
	if !strings.Contains(formula, `version "v1.2.3-rc.1"`) {
		t.Fatal("formula missing prerelease version")
	}
	if !strings.Contains(formula, "agentid_v1.2.3-rc.1_darwin_arm64") {
		t.Fatal("formula missing prerelease URL")
	}
}

func TestGenerateHomebrewFormulaRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name     string
		version  string
		sums     string
		expected string
	}{
		{"invalid version", "0.1.0", homebrewSums(), "invalid version"},
		{"incomplete version", "v1.2", homebrewSums(), "invalid version"},
		{"missing digest", "v0.1.0", homebrewSums(
			homebrewDigestA+"  agentid_v0.1.0_darwin_amd64",
		), "missing digest for"},
		{"invalid digest", "v0.1.0", homebrewSums(
			"bad  agentid_v0.1.0_darwin_amd64",
			homebrewDigestB+"  agentid_v0.1.0_darwin_arm64",
			homebrewDigestC+"  agentid_v0.1.0_linux_amd64",
			homebrewDigestD+"  agentid_v0.1.0_linux_arm64",
		), "invalid digest for"},
		{"duplicate digest", "v0.1.0", homebrewSums(
			homebrewDigestA+"  agentid_v0.1.0_darwin_amd64",
			homebrewDigestA+"  agentid_v0.1.0_darwin_amd64",
			homebrewDigestB+"  agentid_v0.1.0_darwin_arm64",
			homebrewDigestC+"  agentid_v0.1.0_linux_amd64",
			homebrewDigestD+"  agentid_v0.1.0_linux_arm64",
		), "duplicate digest for"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			output, err := runFormulaGenerator(t, tc.version, tc.sums)
			if err == nil {
				t.Fatalf("expected error containing %q", tc.expected)
			}
			if !strings.Contains(output, tc.expected) {
				t.Fatalf("expected %q in output, got %q", tc.expected, output)
			}
		})
	}
}

func TestReleaseWorkflowPublishesHomebrewFormula(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Generate Homebrew formula",
		"scripts/generate-homebrew-formula.sh",
		"dist/release/agentid.rb",
	} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("release workflow missing %q", want)
		}
	}
}

func TestInstallDocsDescribeHomebrewSurface(t *testing.T) {
	data, err := os.ReadFile("../../docs/reference/install.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Homebrew formula", "brew install", "apt/rpm"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("install docs missing %q", want)
		}
	}
}
