package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rajat397/agentid-core/attest"
)

// SoftwareAttestor is the in-core production attestor (method "sw-attest"):
// a configured attestor key signs a statement binding the agent SPIFFE ID,
// trust domain, actor credential digest, nonce and validity window. The
// gate verifies that signature against gate-configured attestor keys
// (`attestor_keys`), so an agent cannot forge a production attestation
// without the attestor key. This is the binary-reachable default; SPIRE
// (optional/spire) remains the library default for SPIRE deployments.
type SoftwareAttestor struct {
	SPIFFEID       string
	TrustDomain    string
	ActorPublicPEM []byte
	Nonce          string
	Signer         Signer
	ValidFor       time.Duration
}

func (a SoftwareAttestor) Attest() (attest.Attestation, error) {
	if a.Signer == nil {
		return attest.Attestation{}, errors.New("sw-attest: signer is required")
	}
	if strings.TrimSpace(a.SPIFFEID) == "" || strings.TrimSpace(a.TrustDomain) == "" {
		return attest.Attestation{}, errors.New("sw-attest: spiffe id and trust domain are required")
	}
	digest, err := attest.CanonicalCredentialDigest(a.ActorPublicPEM)
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("sw-attest: actor public key: %w", err)
	}
	validFor := a.ValidFor
	if validFor <= 0 {
		validFor = 15 * time.Minute
	}
	now := time.Now().UTC()
	statement := map[string]any{
		"method":            "sw-attest",
		"spiffe_id":         a.SPIFFEID,
		"trust_domain":      a.TrustDomain,
		"credential_digest": digest,
		"nonce":             a.Nonce,
		"verified_at":       now.Format(time.RFC3339),
		"valid_until":       now.Add(validFor).Format(time.RFC3339),
	}
	signature, err := a.Signer.Sign(statement)
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("sw-attest: sign statement: %w", err)
	}
	evidenceMap := map[string]any{"statement": statement, "signature": signature.toMap()}
	evidence, err := json.Marshal(evidenceMap)
	if err != nil {
		return attest.Attestation{}, err
	}
	return attest.Attestation{
		Method:           "sw-attest",
		SPIFFEID:         a.SPIFFEID,
		CredentialDigest: digest,
		TrustDomain:      a.TrustDomain,
		VerifiedAt:       statement["verified_at"].(string),
		ValidUntil:       statement["valid_until"].(string),
		Nonce:            a.Nonce,
		Evidence:         string(evidence),
	}, nil
}

// verifySoftwareAttestation checks a sw-attest evidence signature against the
// gate-configured attestor keys and that the signed statement matches the
// attestation fields exactly.
func verifySoftwareAttestation(att *attest.Attestation, attestorKeys map[string]string) error {
	if len(attestorKeys) == 0 {
		return errors.New("WA-E001: sw-attest attestation but no attestor keys configured")
	}
	value, err := DecodeJSON([]byte(att.Evidence))
	if err != nil {
		return fmt.Errorf("WA-E001: sw-attest evidence invalid: %w", err)
	}
	doc := AsMap(value)
	statement := AsMap(doc["statement"])
	if statement == nil {
		return errors.New("WA-E001: sw-attest evidence missing statement")
	}
	signature := signatureFromMap(doc["signature"])
	if signature.Kid == "" {
		return errors.New("WA-E001: sw-attest evidence missing signer kid")
	}
	keyPEM, ok := attestorKeys[signature.Kid]
	if !ok || keyPEM == "" {
		return fmt.Errorf("WA-E001: sw-attest signer %q is not a trusted attestor key", signature.Kid)
	}
	if !VerifySignature(signature.Alg, keyPEM, statement, signature.Value) {
		return errors.New("WA-E001: sw-attest evidence signature invalid")
	}
	want := map[string]string{
		"method":            "sw-attest",
		"spiffe_id":         att.SPIFFEID,
		"trust_domain":      att.TrustDomain,
		"credential_digest": att.CredentialDigest,
		"nonce":             att.Nonce,
		"verified_at":       att.VerifiedAt,
		"valid_until":       att.ValidUntil,
	}
	for field, expected := range want {
		if got := stringField(statement, field); got != expected {
			return fmt.Errorf("WA-E001: sw-attest statement %s %q does not match attestation %q", field, got, expected)
		}
	}
	return nil
}
