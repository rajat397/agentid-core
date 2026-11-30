package agentid

import (
	"strings"
	"testing"
)

func TestParseSPIFFEIDValid(t *testing.T) {
	id, err := ParseSPIFFEID("spiffe://example.trust/agent/marketing-agent")
	if err != nil {
		t.Fatal(err)
	}
	if id.TrustDomain != "example.trust" || id.Path != "/agent/marketing-agent" {
		t.Fatalf("parsed = %+v", id)
	}
	if id.Raw != "spiffe://example.trust/agent/marketing-agent" {
		t.Fatalf("raw = %q", id.Raw)
	}
}

func TestParseSPIFFEIDRejectsInvalid(t *testing.T) {
	longTrustDomain := strings.Repeat("a", 256)
	longID := "spiffe://example.trust/" + strings.Repeat("a", 2026)
	tests := []struct {
		name     string
		raw      string
		expected string
	}{
		{"wrong scheme", "http://example.trust/agent", "invalid scheme"},
		{"empty trust domain", "spiffe:///agent", "empty trust domain"},
		{"userinfo", "spiffe://user@example.trust/agent", "invalid trust domain"},
		{"port", "spiffe://example.trust:80/agent", "invalid trust domain"},
		{"query", "spiffe://example.trust/agent?x=1", "query not allowed"},
		{"fragment", "spiffe://example.trust/agent#frag", "fragment not allowed"},
		{"uppercase trust domain", "spiffe://Example.Trust/agent", "invalid trust domain"},
		{"invalid trust domain char", "spiffe://bad!trust/agent", "invalid trust domain"},
		{"percent encoded path", "spiffe://example.trust/agent%2Fother", "percent encoding not allowed"},
		{"empty path segment", "spiffe://example.trust/agent//other", "empty path segment"},
		{"relative path", "spiffe://example.trust/agent/../other", "relative path segment"},
		{"trailing slash", "spiffe://example.trust/agent/", "trailing slash"},
		{"long trust domain", "spiffe://" + longTrustDomain + "/agent", "trust domain too long"},
		{"long id", longID, "SPIFFE ID too long"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseSPIFFEID(tc.raw)
			oauthExpectError(t, err, tc.expected)
		})
	}
}

func TestVerifySPIFFEIDTrustDomainAllowlist(t *testing.T) {
	id := "spiffe://example.trust/agent/marketing-agent"
	if _, err := VerifySPIFFEID(id, []string{"example.trust"}); err != nil {
		t.Fatal(err)
	}
	_, err := VerifySPIFFEID(id, []string{"other.trust"})
	oauthExpectError(t, err, "trust domain not allowed")
	_, err = VerifySPIFFEID(id, nil)
	oauthExpectError(t, err, "trust domain allowlist required")
}

func TestVerifySPIFFEIDBinding(t *testing.T) {
	id := "spiffe://example.trust/agent/marketing-agent"
	verified, err := VerifySPIFFEIDBinding(id, id, []string{"example.trust"})
	if err != nil {
		t.Fatal(err)
	}
	if verified.TrustDomain != "example.trust" {
		t.Fatalf("trust domain = %q", verified.TrustDomain)
	}

	_, err = VerifySPIFFEIDBinding(id, "spiffe://example.trust/agent/other", []string{"example.trust"})
	oauthExpectError(t, err, "SPIFFE ID binding mismatch")

	_, err = VerifySPIFFEIDBinding(id, "not-a-spiffe-id", []string{"example.trust"})
	oauthExpectError(t, err, "invalid scheme")

	_, err = VerifySPIFFEIDBinding(id, id, []string{"other.trust"})
	oauthExpectError(t, err, "trust domain not allowed")
}
