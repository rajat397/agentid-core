package agentid

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// P4-C (adversarial P2/F9): a status token whose iat is in the future is never
// CURRENT, and its age is the true signed (negative) age, not clamped to 0.
func TestP4CFutureDatedOfflineStatusNotCurrent(t *testing.T) {
	signer, _ := newSigner(t, "p4c_offline_future")
	now := time.Now()
	future := mustStatusToken(t, signer, []int{StatusValid, StatusValid}, int(now.Add(time.Hour).Unix()), 1)
	bundle := EvidenceBundle{
		Profile:      ExampleProfile().Document(),
		SignerKeys:   signer.PublicKeys(),
		Delegations:  []map[string]any{{"status_list": map[string]any{"idx": 0, "uri": "https://example.invalid/status"}}},
		StatusTokens: []string{future},
	}
	entries := OfflineStatusReport(bundle, now)
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Label == OfflineStatusCurrent {
		t.Fatalf("future-dated token reported CURRENT: %+v", entries[0])
	}
	if entries[0].Label != OfflineStatusUnverifiable {
		t.Fatalf("future-dated token label = %q want UNVERIFIABLE", entries[0].Label)
	}
	if entries[0].AgeSeconds >= 0 {
		t.Fatalf("future-dated token age clamped instead of true signed age: %+v", entries[0])
	}
}

// P4-C (adversarial P2/F9): a delegation reference with no bundled status
// token yields an UNVERIFIABLE entry instead of being silently omitted.
func TestP4CMissingReferencedOfflineStatusReported(t *testing.T) {
	signer, _ := newSigner(t, "p4c_offline_missing")
	now := time.Now()
	bundle := EvidenceBundle{
		Profile:     ExampleProfile().Document(),
		SignerKeys:  signer.PublicKeys(),
		Delegations: []map[string]any{{"status_list": map[string]any{"idx": 0, "uri": "https://example.invalid/status"}}},
	}
	entries := OfflineStatusReport(bundle, now)
	if len(entries) != 1 || !entries[0].MissingReference || entries[0].Label != OfflineStatusUnverifiable {
		t.Fatalf("missing referenced token not reported UNVERIFIABLE: %+v", entries)
	}
}

// P4-C (adversarial P2/F9): revocation matching is by (uri, idx), not index
// alone; a revoked index in one status list does not revoke a different URI.
func TestP4COfflineStatusRevocationMatchesURI(t *testing.T) {
	signer, _ := newSigner(t, "p4c_offline_uri")
	now := time.Now()
	iat := int(now.Unix())
	tokA, err := BuildStatusToken("https://a.example.invalid/status", []int{StatusRevoked, StatusValid}, signer, iat, iat+600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	tokB, err := BuildStatusToken("https://b.example.invalid/status", []int{StatusValid, StatusValid}, signer, iat, iat+600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	bundle := EvidenceBundle{
		Profile:      ExampleProfile().Document(),
		SignerKeys:   signer.PublicKeys(),
		Delegations:  []map[string]any{{"status_list": map[string]any{"idx": 0, "uri": "https://b.example.invalid/status"}}},
		StatusTokens: []string{tokA, tokB},
	}
	entries := OfflineStatusReport(bundle, now)
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, entry := range entries {
		if entry.Label == OfflineStatusRevoked {
			t.Fatalf("revocation at the same index in another URI revoked the report: %+v", entries)
		}
	}
}

// P4-C (adversarial P2/F9): evidence verify gives a REVOKED bundle its own
// verdict and exit code (not the stale VALID_AT_DECISION_TIME verdict).
func TestP4CEvidenceVerifyRevokedVerdict(t *testing.T) {
	signer, _ := newSigner(t, "p4c_offline_cli")
	idx := 0
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: signer, NoPQ: true, StatusIdx: &idx,
			StatusURI: "https://example.invalid/status",
		})
	if err != nil {
		t.Fatal(err)
	}
	ledger := &Ledger{}
	if _, _, err := Act(ledger, []Delegation{delegation}, testAction(), ExampleProfile(),
		leafPubBytes(t, signer), ActOptions{Signer: signer}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	revTok := mustStatusToken(t, signer, []int{StatusRevoked, StatusValid}, int(now.Unix()), 1)
	bundle, err := BuildEvidenceBundle("audit", ledger, []Delegation{delegation}, ExampleProfile(),
		nil, []string{revTok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := WriteBundle(path, bundle); err != nil {
		t.Fatal(err)
	}
	stdout, _, code := runCLI(t, "evidence", "verify", "--self-consistent", "--file", path)
	if code != 2 {
		t.Fatalf("revoked bundle exit=%d want 2 (UNVERIFIED, authority-now refused): %s", code, stdout)
	}
	if !strings.Contains(stdout, "UNVERIFIED") || !strings.Contains(stdout, "authority_now=UNKNOWN") {
		t.Fatalf("revoked bundle lacks UNVERIFIED/UNKNOWN authority reporting: %s", stdout)
	}
	if strings.Contains(stdout, "evidence bundle VERIFIED (") {
		t.Fatalf("revoked bundle printed VERIFIED: %s", stdout)
	}
}

// P4-C (adversarial confirmation): a present-but-unverifiable token whose
// payload URI matches the delegation reference yields one UNVERIFIABLE entry,
// not an extra MissingReference entry.
func TestP4COfflineUnverifiableTokenNotAlsoMissing(t *testing.T) {
	tokenSigner, _ := newSigner(t, "p4c_offline_tok")
	bundleSigner, _ := newSigner(t, "p4c_offline_bundle")
	now := time.Now()
	token, err := BuildStatusToken("https://example.invalid/status", []int{StatusValid}, tokenSigner,
		int(now.Unix()), int(now.Unix())+600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	bundle := EvidenceBundle{
		Profile:      ExampleProfile().Document(),
		SignerKeys:   bundleSigner.PublicKeys(),
		Delegations:  []map[string]any{{"status_list": map[string]any{"idx": 0, "uri": "https://example.invalid/status"}}},
		StatusTokens: []string{token},
	}
	entries := OfflineStatusReport(bundle, now)
	if len(entries) != 1 {
		t.Fatalf("entries=%+v want exactly 1 (no duplicate missing-reference entry)", entries)
	}
	if entries[0].MissingReference || entries[0].Label != OfflineStatusUnverifiable {
		t.Fatalf("entry=%+v want UNVERIFIABLE without MissingReference", entries[0])
	}
}
