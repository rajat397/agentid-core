package agentid

import (
	"path/filepath"
	"strings"
	"testing"
)

// R5 slice (a): every coverage report carries the mechanical scope
// statement — gated paths are MCP-wrapped calls only; unwrapped paths
// are out of scope by design (I7/I8).
func TestCoverageScopeStatement(t *testing.T) {
	cfg := p8TestConfig()
	report := GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	if !strings.Contains(report.Scope, "MCP-wrapped") {
		t.Fatalf("scope statement missing MCP-wrapped scoping: %q", report.Scope)
	}
	if !strings.Contains(report.Scope, "out of scope") {
		t.Fatalf("scope statement must name unwrapped paths out of scope: %q", report.Scope)
	}
	if report.EvidenceDigest == "" {
		t.Fatal("report missing evidence digest")
	}
	// The evidence digest binds the scope field: recomputation over the
	// same report (digest zeroed) reproduces it exactly.
	if coverageEvidenceDigest(report) != report.EvidenceDigest {
		t.Fatal("evidence digest does not bind the scope-stamped report")
	}
}

// The refused-config coverage record carries the scope statement too.
func TestCoverageScopeStatementOnRefusedConfig(t *testing.T) {
	stdout, _, code := runCLI(t, "doctor", "coverage", "--config", filepath.Join(t.TempDir(), "missing.json"))
	if code != 1 {
		t.Fatalf("refused-config coverage exit = %d, want 1", code)
	}
	if !strings.Contains(stdout, "MCP-wrapped") {
		t.Fatalf("refused-config report missing scope statement: %s", stdout)
	}
}
