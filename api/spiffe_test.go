package api

import "testing"

func TestSPIFFEVerifierPublicWrapper(t *testing.T) {
	id := "spiffe://example.trust/agent/marketing-agent"
	parsed, err := ParseSPIFFEID(id)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.TrustDomain != "example.trust" {
		t.Fatalf("parsed trust domain = %q", parsed.TrustDomain)
	}
	if _, err := VerifySPIFFEID(id, []string{"example.trust"}); err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySPIFFEIDBinding(id, id, []string{"example.trust"})
	if err != nil {
		t.Fatal(err)
	}
	if verified.TrustDomain != "example.trust" {
		t.Fatalf("trust domain = %q", verified.TrustDomain)
	}
}
