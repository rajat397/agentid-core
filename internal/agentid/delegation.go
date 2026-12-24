package agentid

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rajat397/agentid-core/attest"
)

// structuralExpiry parses a delegation expiry in the wire layout and refuses
// a missing or zero-value instant as missing, never as the epoch (P4-R01).
func structuralExpiry(text string) (time.Time, error) {
	if strings.TrimSpace(text) == "" {
		return time.Time{}, errors.New("missing expiry")
	}
	parsed, err := time.Parse(timeLayout, text)
	if err != nil {
		return time.Time{}, fmt.Errorf("unparseable expiry %q", text)
	}
	if parsed.IsZero() {
		return time.Time{}, errors.New("missing expiry (zero-value time)")
	}
	return parsed, nil
}

// DelegationOptions controls creation of one signed authority hop.
type DelegationOptions struct {
	Parent *Delegation
	// Ancestors is the parent's own chain, oldest first and excluding Parent.
	// With Parent it forms the parent graph checked for cycles at issuance
	// (P2-R08); a reconciling store supplies it, a single-hop caller may omit it.
	Ancestors      []Delegation
	ActorPublicPEM []byte
	IssuerID       string
	Signer         Signer
	Attestor       attest.Attestor
	PQSigner       Signer
	NoPQ           bool
	Version        *AgentVersion
	StatusIdx      *int
	StatusURI      string
}

// CreateDelegation mints a signed, attenuating delegation hop.
func CreateDelegation(privatePEM []byte, subject map[string]any, actorID string,
	constraints map[string]any, expiresAt string, opts DelegationOptions) (Delegation, error) {
	if opts.Signer != nil && len(privatePEM) > 0 {
		return Delegation{}, errors.New("provide either private_pem or signer, not both")
	}
	if opts.Signer == nil && len(privatePEM) == 0 {
		return Delegation{}, errors.New("a private_pem or a signer is required")
	}
	// Structural expiry at issue (P4-R01): an authority object that cannot
	// name its expiry is never minted.
	if _, err := structuralExpiry(expiresAt); err != nil {
		return Delegation{}, fmt.Errorf("delegation expiry: %w", err)
	}
	var signerPublic []byte
	var err error
	if opts.Signer != nil {
		pem, err := opts.Signer.PublicKey(opts.Signer.Kid())
		if err != nil {
			return Delegation{}, err
		}
		signerPublic = []byte(pem)
	} else {
		key, err := ParsePrivatePEM(privatePEM)
		if err != nil {
			return Delegation{}, err
		}
		signerPublic, err = PublicPEMFromPrivate(key)
		if err != nil {
			return Delegation{}, err
		}
	}
	// The child constraints are constructed only by the lattice meet
	// (P2-R01): every dimension is checked against the parent, including the
	// hop dimensions (expiry, depth) that live beside constraints on the wire.
	childView, err := ParseConstraints(constraints)
	if err != nil {
		return Delegation{}, err
	}
	depth := 1
	if opts.Parent != nil {
		// A cycle in the parent graph is refused before anything is signed
		// (P2-R08); the depth cap below is the second, independent bound.
		graph := make([]Delegation, 0, len(opts.Ancestors)+1)
		graph = append(graph, opts.Ancestors...)
		graph = append(graph, *opts.Parent)
		if problems := chainGraphProblems(graph); len(problems) > 0 {
			return Delegation{}, fmt.Errorf("parent graph rejected at issuance: %s",
				strings.Join(problems, "; "))
		}
		depth = opts.Parent.ChainDepth + 1
		parentView, err := ParseConstraints(opts.Parent.Constraints)
		if err != nil {
			return Delegation{}, err
		}
		parentView.ExpiresAt = opts.Parent.ExpiresAt
		parentView.Depth = opts.Parent.ChainDepth
		childView.ExpiresAt = expiresAt
		childView.Depth = depth
		meet, err := Attenuate(parentView, childView)
		if err != nil {
			return Delegation{}, err
		}
		constraints = meet.Document
		pinned := stringField(opts.Parent.Actor, "verification_key")
		if pinned != "" {
			if pinned != string(signerPublic) {
				return Delegation{}, errors.New(
					"issuer key does not match parent's pinned actor verification_key")
			}
		}
	}

	issued := nowISO()
	spiffe := "spiffe://example.trust/agent/" + actorID
	parentID := ""
	if opts.Parent != nil {
		parentID = opts.Parent.ID
	}
	idMaterial, err := CanonicalJSON([]any{
		principalSubject(subject), spiffe, issued, parentID,
	})
	if err != nil {
		return Delegation{}, err
	}
	id := "dlg_" + DigestSHA256(idMaterial)[:16]
	issuerID := opts.IssuerID
	if issuerID == "" {
		if opts.Parent != nil {
			issuerID = stringField(opts.Parent.Actor, "id")
		} else {
			issuerID = principalSubject(subject)
		}
	}
	issuer := map[string]any{"id": issuerID, "kid": KeyFingerprint(signerPublic)}
	var attestation *attest.Attestation
	if opts.Attestor != nil {
		issued, err := opts.Attestor.Attest()
		if err != nil {
			return Delegation{}, err
		}
		attestation = &issued
		spiffe = issued.SPIFFEID
	}
	actor := map[string]any{"type": "agent", "id": actorID, "spiffe_id": spiffe}
	if len(opts.ActorPublicPEM) > 0 {
		actor["verification_key"] = string(opts.ActorPublicPEM)
	}
	if opts.Version != nil {
		actor["version"] = opts.Version.toMap()
	}

	body := map[string]any{
		"actor":                actor,
		"chain_depth":          depth,
		"constraints":          constraints,
		"expires_at":           expiresAt,
		"id":                   id,
		"issued_at":            issued,
		"parent_delegation_id": parentID,
		"subject":              subject,
		"issuer":               issuer,
	}
	var statusList map[string]any
	if opts.StatusIdx != nil {
		uri := opts.StatusURI
		if uri == "" {
			uri = "https://example.invalid/status"
		}
		statusList = map[string]any{"idx": *opts.StatusIdx, "uri": uri}
		body["status_list"] = statusList
	}
	if attestation != nil {
		body["attestation"] = attestation
	}

	var signature Signature
	if opts.Signer != nil {
		signature, err = opts.Signer.Sign(body)
		if err != nil {
			return Delegation{}, err
		}
	} else {
		key, err := ParsePrivatePEM(privatePEM)
		if err != nil {
			return Delegation{}, err
		}
		value, err := Sign(key, body)
		if err != nil {
			return Delegation{}, err
		}
		signature = Signature{Alg: "ES256", Kid: stringValue(issuer["kid"]), Value: value}
	}
	keys := map[string]string{}
	primaryKeys := map[string]string{}
	if opts.Signer != nil {
		primaryKeys = opts.Signer.PublicKeys()
	} else {
		primaryKeys[signature.Kid] = string(signerPublic)
	}
	for kid, material := range primaryKeys {
		keys[kid] = material
	}
	var extraSignatures []Signature
	if !opts.NoPQ {
		pq := opts.PQSigner
		if pq == nil {
			pq, err = DefaultPQSigner()
			if err != nil {
				return Delegation{}, err
			}
		}
		extraSignature, err := pq.Sign(body)
		if err != nil {
			return Delegation{}, err
		}
		extraSignatures = []Signature{extraSignature}
		for kid, material := range pq.PublicKeys() {
			keys[kid] = material
		}
	}
	return Delegation{
		ID: id, Subject: subject, Actor: actor, ParentDelegationID: parentID,
		ChainDepth: depth, Constraints: constraints, IssuedAt: issued,
		ExpiresAt: expiresAt, Signature: signature, Issuer: issuer,
		StatusList: statusList, Attestation: attestation,
		SignerKeys: keys, Signatures: extraSignatures,
	}, nil
}

func nowISO() string {
	return dateTimeNow().Format(timeLayout)
}

// principalSubject is the identity inside a delegation subject map: the v1
// projection's "subject", or the legacy import spelling "id" (P1-R14).
func principalSubject(subject map[string]any) string {
	if s := stringField(subject, "subject"); s != "" {
		return s
	}
	return stringField(subject, "id")
}

// VerifyDelegation checks one hop's signature against a pinned public key.
func VerifyDelegation(publicPEM []byte, delegation Delegation) bool {
	key, err := ParsePublicPEM(publicPEM)
	if err != nil {
		return false
	}
	return Verify(key, delegation.UnsignedBody(), delegation.Signature.Value)
}
