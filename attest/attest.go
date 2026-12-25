// Package attest defines the workload-attestation boundary for agent
// identities. Implementations range from a labeled dev attestor to a SPIRE
// Workload API adapter (optional module, kept out of the core dependency set).
package attest

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
	"time"
)

// Attestation binds a verified workload identity to a credential.
type Attestation struct {
	// Method is the attestor kind (dev|spire|mtls|sw-attest), stamped by the
	// attestor implementation itself, never by caller-supplied evidence text.
	Method           string `json:"method,omitempty"`
	SPIFFEID         string `json:"spiffe_id"`
	CredentialDigest string `json:"credential_digest"`
	TrustDomain      string `json:"trust_domain"`
	// VerifiedAt is when the attestor verified the workload (RFC3339 UTC).
	VerifiedAt string `json:"verified_at,omitempty"`
	// Nonce binds this attestation to one issuance/session challenge.
	Nonce      string `json:"nonce,omitempty"`
	ValidUntil string `json:"valid_until"`
	Evidence   string `json:"evidence"`
}

// IsDev reports whether this attestation came from the development attestor.
// Legacy dev attestations without a stamped method are recognised by their
// evidence label so they cannot be renamed into production.
func (a Attestation) IsDev() bool {
	if a.Method == "dev" {
		return true
	}
	return strings.HasPrefix(a.Evidence, "dev-attestor")
}

// ProductionMethod reports whether the stamped method is a production
// attestor kind. Renamed or unknown methods are not production methods.
func (a Attestation) ProductionMethod() bool {
	switch a.Method {
	case "spire", "mtls", "sw-attest":
		return true
	}
	return false
}

// CanonicalCredentialDigest hashes the canonical PEM encoding of the public
// key in pemBytes. Equivalent PEM encodings of one key digest identically.
func CanonicalCredentialDigest(pemBytes []byte) (string, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", errors.New("attest: invalid public key PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(parsed)
	if err != nil {
		return "", err
	}
	canonical := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return CredentialDigest(canonical), nil
}

// Attestor issues a fresh attestation for the workload it represents.
type Attestor interface {
	Attest() (Attestation, error)
}

// CredentialDigest is the SHA-256 of a public key's canonical bytes.
func CredentialDigest(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])
}

// DevAttestor is a local, labeled development attestor — NOT FOR PRODUCTION.
// It binds an actor ID and public key without verifying the workload.
type DevAttestor struct {
	SPIFFEID  string
	PublicKey []byte
	ValidFor  time.Duration
	Nonce     string
}

// Attest returns a deterministic, short-lived development attestation.
func (d DevAttestor) Attest() (Attestation, error) {
	validFor := d.ValidFor
	if validFor <= 0 {
		validFor = 15 * time.Minute
	}
	now := time.Now().UTC()
	// Canonical digest so equivalent PEM encodings of one key match the gate.
	// A non-PEM key cannot form a verifiable attestation: fail closed.
	digest, err := CanonicalCredentialDigest(d.PublicKey)
	if err != nil {
		return Attestation{}, err
	}
	return Attestation{
		Method:           "dev",
		SPIFFEID:         d.SPIFFEID,
		CredentialDigest: digest,
		TrustDomain:      "example.trust",
		VerifiedAt:       now.Format(time.RFC3339),
		Nonce:            d.Nonce,
		ValidUntil:       now.Add(validFor).Format(time.RFC3339),
		Evidence:         "dev-attestor (NOT FOR PRODUCTION)",
	}, nil
}
