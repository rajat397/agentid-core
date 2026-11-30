package agentid

import (
	"os"
	"strings"
	"testing"
)

func TestReleaseDocsStateSBOMAndProvenanceVerification(t *testing.T) {
	data, err := os.ReadFile("../../docs/reference/releases.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"SBOM",
		"provenance",
		"tag",
		"cosign verify-attestation",
		"--type spdx",
		"predicate type must match",
		"has not been executed",
		"a tag alone is not evidence",
		"Standalone downloadable SBOM/provenance files are not published",
	} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("releases.md missing %q", want)
		}
	}
}

func TestReleaseEvidenceDocStatesScopeHonestly(t *testing.T) {
	data, err := os.ReadFile("../../docs/reference/release-evidence-e2-e4.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"No tagged-release execution is claimed as observed",
		"no standalone SBOM",
		"Done means workflow-configured and documented here",
	} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("release evidence doc missing %q", want)
		}
	}
}
