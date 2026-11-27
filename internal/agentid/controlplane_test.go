package agentid

import (
	"testing"
	"time"
)

func signedPolicyBundle(t *testing.T, signer Signer) PolicyBundle {
	t.Helper()
	profile := ExampleProfile()
	digest, err := profile.Digest()
	if err != nil {
		t.Fatal(err)
	}
	bundle := PolicyBundle{
		Profile:  profile.Document(),
		Digest:   digest,
		IssuedAt: dateTimeNow().Format(timeLayout),
	}
	bundle.Signature, err = signer.Sign(PolicyBundleBody(bundle))
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func TestPolicyBundleSignatureAndDigestAreEnforced(t *testing.T) {
	signer, _ := newSigner(t, "cp_key")
	cache := NewPolicyCache(signer.PublicKeys(), time.Minute)
	tampered := signedPolicyBundle(t, signer)
	tampered.Signature.Value = "tampered"
	if err := cache.Refresh(tampered); err == nil {
		t.Fatal("tampered policy bundle accepted")
	}

	valid := signedPolicyBundle(t, signer)
	valid.Digest = "0"
	var err error
	valid.Signature, err = signer.Sign(PolicyBundleBody(valid))
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Refresh(valid); err == nil {
		t.Fatal("bundle with mismatched digest accepted")
	}
}

func TestStaleCacheFailsClosed(t *testing.T) {
	signer, _ := newSigner(t, "cp_key")
	cache := NewPolicyCache(signer.PublicKeys(), time.Minute)
	if err := cache.Refresh(signedPolicyBundle(t, signer)); err != nil {
		t.Fatalf("valid bundle rejected: %v", err)
	}
	if _, err := cache.Profile(); err != nil {
		t.Fatalf("fresh cache rejected: %v", err)
	}
	cache.Expire()
	if _, err := cache.Profile(); err == nil {
		t.Fatal("stale cache did not fail closed")
	}
}
