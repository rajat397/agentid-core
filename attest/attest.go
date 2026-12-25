// Package attest defines the workload-attestation boundary for agent
// identities. Implementations range from a labeled dev attestor to a SPIRE
// Workload API adapter (optional module, kept out of the core dependency set).
package attest

import (
	"crypto/sha256"
	"encoding/hex"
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
	return a.Method == "" && strings.HasPrefix(a.Evidence, "dev-attestor")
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
}

// Attest returns a deterministic, short-lived development attestation.
func (d DevAttestor) Attest() (Attestation, error) {
	validFor := d.ValidFor
	if validFor <= 0 {
		validFor = 15 * time.Minute
	}
	now := time.Now().UTC()
	return Attestation{
		Method:           "dev",
		SPIFFEID:         d.SPIFFEID,
		CredentialDigest: CredentialDigest(d.PublicKey),
		TrustDomain:      "example.trust",
		VerifiedAt:       now.Format(time.RFC3339),
		ValidUntil:       now.Add(validFor).Format(time.RFC3339),
		Evidence:         "dev-attestor (NOT FOR PRODUCTION)",
	}, nil
}
