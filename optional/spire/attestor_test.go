package spireadapter

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/rajat397/agentid-core/attest"
)

func TestAttestationForCertDigestMatchesCanonicalPEM(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0xC0FFEE),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	got, err := attestationForCert(cert, "spiffe://example.trust/agent/x", "example.trust", cert.NotAfter.UTC().Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "spire" || got.Nonce == "" || got.VerifiedAt == "" {
		t.Fatalf("projection = %+v", got)
	}
	pkixDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	canonicalPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixDER})
	want, err := attest.CanonicalCredentialDigest(canonicalPEM)
	if err != nil {
		t.Fatal(err)
	}
	if got.CredentialDigest != want {
		t.Fatalf("SPIRE credential digest %q != canonical gate digest %q", got.CredentialDigest, want)
	}
	// The raw-DER digest must NOT match: this pins the regression fixed in P6-A.
	if raw := attest.CredentialDigest(pkixDER); raw == got.CredentialDigest {
		t.Fatal("SPIRE projection hashed raw DER instead of canonical PEM")
	}
}
