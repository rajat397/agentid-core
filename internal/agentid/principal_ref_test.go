package agentid

import (
	"strings"
	"testing"
)

// P1-M / P5 §3 / P1-R01: the mandate principal is a typed OIDC-verifiable
// reference (kind, issuer, subject, optional claims_digest), never a raw email
// and never a free-form map.
func TestMandateV1PrincipalRef(t *testing.T) {
	valid := v1Mandate(map[string]any{
		"principal": map[string]any{
			"kind":    "human",
			"issuer":  "https://accounts.example.com",
			"subject": "oidc|acme|usr_1",
		},
	})
	if err := v1Err(t, valid); err != nil {
		t.Fatalf("valid PrincipalRef rejected: %v", err)
	}
	org := v1Mandate(map[string]any{
		"principal": map[string]any{
			"kind":          "org",
			"issuer":        "https://accounts.example.com",
			"subject":       "acme",
			"claims_digest": "md_0123456789abcdef",
		},
	})
	if err := v1Err(t, org); err != nil {
		t.Fatalf("org PrincipalRef with claims_digest rejected: %v", err)
	}

	cases := map[string]map[string]any{
		"missing subject":   {"kind": "human", "issuer": "https://accounts.example.com"},
		"raw email subject": {"kind": "human", "issuer": "https://accounts.example.com", "subject": "user@example.com"},
		"unknown kind":      {"kind": "agent", "issuer": "https://accounts.example.com", "subject": "oidc|acme|usr_1"},
		// Legacy shape: import-only, its keys are rejected by v1 strict
		// decoding (P1-R14).
		"legacy map": {"type": "human", "id": "oidc|acme|usr_1"},
	}
	for name, principal := range cases {
		m := v1Mandate(map[string]any{"principal": principal})
		if err := v1Err(t, m); err == nil {
			t.Errorf("%s: v1 mandate accepted, want error", name)
		}
	}
	// The issuer is a trust anchor, so its presence is an installability
	// requirement, not a policy one (P1-U).
	m := v1Mandate(map[string]any{"principal": map[string]any{"kind": "human", "subject": "oidc|acme|usr_1"}})
	if err := v1Err(t, m); err != nil {
		t.Errorf("policy-only principal rejected: %v", err)
	}
	if err := v1TrustErr(t, m, testTrustBaseline()); err == nil || !strings.Contains(err.Error(), "principal.issuer") {
		t.Errorf("err = %v, want a principal.issuer installability error", err)
	}
}

// The delegation pipeline receives an explicit projection of the typed
// principal, and the delegation identity helpers read it back.
func TestPrincipalRefProjection(t *testing.T) {
	p := PrincipalRef{Kind: "org", Issuer: "https://accounts.example.com", Subject: "acme", ClaimsDigest: "md_abc"}
	m := p.ToMap()
	if m["kind"] != "org" || m["issuer"] != "https://accounts.example.com" ||
		m["subject"] != "acme" || m["claims_digest"] != "md_abc" {
		t.Fatalf("projection = %v", m)
	}
	if got := principalSubject(m); got != "acme" {
		t.Fatalf("principalSubject(v1 projection) = %q, want acme", got)
	}
	// Legacy delegation subjects (import-only) still resolve by their id.
	if got := principalSubject(map[string]any{"type": "human", "id": "usr_1"}); got != "usr_1" {
		t.Fatalf("principalSubject(legacy map) = %q, want usr_1", got)
	}
}
