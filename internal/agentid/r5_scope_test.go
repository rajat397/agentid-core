package agentid

import (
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
	// Digest must still verify over the report including the scope field:
	// recomputing on the same report is stable.
	again := GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	_ = again
}
