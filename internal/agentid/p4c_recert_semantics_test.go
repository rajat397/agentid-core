package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// P4-C (adversarial P3/F12): the latest recertification decision wins: a later
// "rejected" decision re-dues the mandate even though an earlier "recertified"
// record exists.
func TestP4CRejectedRecertificationRedues(t *testing.T) {
	decider, _ := newSigner(t, "p4c_rec_reject")
	store := NewRecertStore("", p4cTrustedKeys(decider))
	now := time.Now().UTC()
	if _, err := store.Record("digest-r", 1, "recertified", p4bPrincipal("carol"), decider, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Record("digest-r", 1, "rejected", p4bPrincipal("carol"), decider, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if last, found, err := store.LastRecertified("digest-r", 1); err != nil || found {
		t.Fatalf("later rejection still yields a valid recertified anchor: last=%v found=%v err=%v", last, found, err)
	}
	now2 := time.Now().UTC()
	wrapper, _ := p4bWrapper(t, func(c *MCPWrapperConfig) {
		c.MandateDigest = "digest-r"
		c.MandateVersion = 1
		c.MandateIssuedAt = now.Add(-48 * time.Hour)
		c.RecertifyEvery = 24 * time.Hour
		c.Recerts = store
	})
	if !wrapper.recertificationDue() {
		t.Fatal("mandate not recert_due after a later rejected decision")
	}
	_ = now2
}

func p4cJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// P4-C (adversarial P3/F12): recertification decisions dated beyond the
// allowed clock skew are refused at record time and fail closed at read time.
func TestP4CFutureDatedRecertificationRejected(t *testing.T) {
	decider, _ := newSigner(t, "p4c_rec_future")
	store := NewRecertStore("", p4cTrustedKeys(decider))
	if _, err := store.Record("digest-f", 1, "recertified", p4bPrincipal("carol"), decider,
		time.Now().UTC().Add(2*time.Hour)); err == nil {
		t.Fatal("future-dated recertification accepted")
	}

	// A signed future-dated record placed in the store file directly must not
	// anchor the window (fail closed at read).
	dir := t.TempDir()
	fileStore := NewRecertStore(dir, p4cTrustedKeys(decider))
	rec := RecertificationRecord{
		MandateDigest: "digest-f", MandateVersion: 1, Decision: "recertified",
		DecidedBy: p4bPrincipal("mallory"), DecidedAt: time.Now().UTC().Add(2 * time.Hour),
	}
	pub, err := decider.PublicKey(decider.Kid())
	if err != nil {
		t.Fatal(err)
	}
	rec.SignerPublic = pub
	rec.Signature, err = decider.Sign(rec.body())
	if err != nil {
		t.Fatal(err)
	}
	raw := `{"records":[{"mandate_digest":"digest-f","mandate_version":1,"decision":"recertified","decided_by":{"kind":"human","issuer":"https://accounts.example.com","subject":"mallory"},"decided_at":"` + rec.DecidedAt.Format(time.RFC3339) + `","signature":{"alg":"` + rec.Signature.Alg + `","kid":"` + rec.Signature.Kid + `","value":"` + rec.Signature.Value + `"},"signer_public":` + string(p4cJSON(pub)) + `}]}`
	if err := os.WriteFile(filepath.Join(dir, "recertifications.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := fileStore.LastRecertified("digest-f", 1); err == nil || found {
		t.Fatalf("future-dated signed record accepted: found=%v err=%v", found, err)
	}
}

// P4-C (adversarial P3/F12): a mandate version mismatch is always refused,
// including when the expected version is zero.
func TestP4CVerifyRecertificationRequiresExactVersion(t *testing.T) {
	decider, _ := newSigner(t, "p4c_rec_ver")
	store := NewRecertStore("", p4cTrustedKeys(decider))
	rec, err := store.Record("digest-v", 1, "recertified", p4bPrincipal("carol"), decider, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRecertification(rec, "digest-v", 0, p4cTrustedKeys(decider)); err == nil ||
		!strings.Contains(err.Error(), "version") {
		t.Fatalf("version 0 expected accepted record version 1: %v", err)
	}
}
