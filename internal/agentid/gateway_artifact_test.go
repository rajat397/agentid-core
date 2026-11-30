package agentid

import (
	"os"
	"strings"
	"testing"
)

func TestGatewayProofExportArtifactContract(t *testing.T) {
	data, err := os.ReadFile("../../docs/partner/gateway-proof-export.md")
	if err != nil {
		t.Fatal(err)
	}
	artifact := string(data)
	for _, want := range []string{
		"Status: internal draft for partner review",
		"not published",
		"no partnership implied",
		"one distribution channel",
		"product-led local download",
		"Gateway owns UX",
		"portable evidence",
		"agentid-evidence/v1",
		"agentid evidence export",
		"agentid evidence verify",
		"/v1/keys",
		"/receipts/verify",
		"schema drift",
		"credential values",
		"operator config",
		"Claims we do not make",
		"This artifact claims no certification, no hosted SaaS, no trusted third party",
		"Falsifier",
	} {
		if !strings.Contains(artifact, want) {
			t.Fatalf("gateway artifact missing %q", want)
		}
	}
}
