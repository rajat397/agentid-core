// Package spireadapter attests workloads through a SPIRE agent's Workload API.
// It is an optional module: the core agentid module has no third-party deps.
package spireadapter

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/rajat397/agentid-core/attest"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// Attestor fetches an X509-SVID from the local SPIRE agent and projects it
// into an agentid attestation.
type Attestor struct {
	SocketPath          string
	ExpectedTrustDomain string
	ValidFor            time.Duration
}

// Attest implements attest.Attestor.
func (a Attestor) Attest() (attest.Attestation, error) {
	options := []workloadapi.ClientOption{}
	if a.SocketPath != "" {
		options = append(options, workloadapi.WithAddr("unix://"+a.SocketPath))
	}
	svid, err := workloadapi.FetchX509SVID(context.Background(), options...)
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("SPIRE Workload API: %w", err)
	}
	spiffeID := svid.ID.String()
	domain := svid.ID.TrustDomain().String()
	if a.ExpectedTrustDomain != "" && domain != a.ExpectedTrustDomain {
		return attest.Attestation{}, fmt.Errorf(
			"unexpected SPIFFE trust domain %q (want %q)", domain, a.ExpectedTrustDomain)
	}
	if len(svid.Certificates) == 0 {
		return attest.Attestation{}, fmt.Errorf("X509-SVID has no certificate")
	}
	cert := svid.Certificates[0]
	validUntil := cert.NotAfter.UTC().Format(time.RFC3339)
	if a.ValidFor > 0 {
		validUntil = time.Now().UTC().Add(a.ValidFor).Format(time.RFC3339)
	}
	return attestationForCert(cert, spiffeID, domain, validUntil)
}

// attestationForCert projects one X509-SVID leaf certificate into an
// agentid attestation. The credential digest is over the canonical PEM
// encoding of the certificate public key, matching the gate's canonical
// actor-key digest.
func attestationForCert(cert *x509.Certificate, spiffeID, domain, validUntil string) (attest.Attestation, error) {
	credentialDER, err := x509MarshalPKIX(cert)
	if err != nil {
		return attest.Attestation{}, err
	}
	credentialPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: credentialDER})
	return attest.Attestation{
		Method:           "spire",
		SPIFFEID:         spiffeID,
		CredentialDigest: attest.CredentialDigest(credentialPEM),
		Nonce:            cert.SerialNumber.Text(16),
		TrustDomain:      strings.TrimSuffix(domain, "/"),
		VerifiedAt:       time.Now().UTC().Format(time.RFC3339),
		ValidUntil:       validUntil,
		Evidence:         "SPIRE X509-SVID via Workload API (trust domain " + domain + ")",
	}, nil
}
