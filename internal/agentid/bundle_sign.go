package agentid

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
)

// BundlePolicy is the canonical unsigned policy body covered by the bundle
// digest and by the bundle signatures (P1-R06). It is always built from the
// artifacts the gate will enforce - at compile from the objects just written,
// at load from the objects just read - so a signature over it means "this
// exact policy", never a label or a timestamp.
//
// Signatures and issued_at are deliberately not fields here: they are bundle
// metadata, excluded from the digest (design D6). The receipt body digest is a
// different object and does include the receipt's issued_at (P13-R03, SC-2).
type BundlePolicy struct {
	// MandateDigest names the mandate by digest. It is the identity the floor
	// pins, and the gate holds the compiled artifacts, not the mandate file.
	MandateDigest string
	// MandateVersion and MandatePrevDigest are the signed chain position
	// (P1-R08): the mandate version and the digest of its predecessor, empty
	// at version 1.
	MandateVersion    int
	MandatePrevDigest string
	// ApproverRegistry is the registry reference the mandate pins by digest
	// (P1-R11). Signing it here is what lets the gate compare a runtime
	// registry against the pin rather than against an unsigned copy.
	ApproverRegistry *RegistryRef
	// Subject, ActorID, ExpiresAt and Constraints come from the leaf
	// delegation: the enforced authority hop.
	Subject     map[string]any
	ActorID     string
	ExpiresAt   string
	Constraints map[string]any
	// Profile is the validation profile the gate loads.
	Profile map[string]any
	// Tools is the tool registry the gate loads, after compile-time
	// narrowing (budget keys stamped, deny-listed tools still mapped).
	Tools []ToolMapping
	// ProvenanceIndex is the compiled artifact-pointer -> mandate-pointer map.
	ProvenanceIndex map[string]any
	// ProvenanceExemptions is the documented account of enforced elements that
	// are not mandate-derived (artifact pointer -> reason). It is signed with
	// the index so an exemption cannot be added or removed after signing.
	ProvenanceExemptions map[string]any
	// Installable records whether the mandate carried trust the operator can
	// enforce (P1-R01). A draft compiled without trust is policy-valid but
	// not installable, and the gate refuses it.
	Installable bool
}

// Body is the canonical unsigned policy document.
func (p BundlePolicy) Body() map[string]any {
	body := map[string]any{
		"mandate":               p.MandateDigest,
		"mandate_version":       p.MandateVersion,
		"mandate_prev_digest":   p.MandatePrevDigest,
		"approver_registry":     p.ApproverRegistry,
		"subject":               p.Subject,
		"actor_id":              p.ActorID,
		"expires_at":            p.ExpiresAt,
		"constraints":           p.Constraints,
		"profile":               p.Profile,
		"tools":                 p.Tools,
		"provenance_index":      p.ProvenanceIndex,
		"provenance_exemptions": p.ProvenanceExemptions,
	}
	// The predecessor digest and the registry pin are absent rather than
	// empty in the default state, so the same rule (include when present)
	// holds at compile and at load.
	if p.MandatePrevDigest != "" {
		body["mandate_prev_digest"] = p.MandatePrevDigest
	}
	if p.ApproverRegistry != nil {
		body["approver_registry"] = p.ApproverRegistry
	}
	// Installability is the default state, so only the exception is
	// committed: an installable bundle keeps the body it had before the
	// marker existed, and a draft's marker cannot be removed or flipped
	// without breaking the digest.
	if !p.Installable {
		body["installable"] = false
	}
	return body
}

// Digest is the bundle digest: SHA-256 over the canonical policy body.
func (p BundlePolicy) Digest() (string, error) {
	data, err := CanonicalJSON(p.Body())
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// bundlePolicyForDeployment rebuilds the signed policy body from a loaded
// deployment. Every input is something the gate will enforce, so the rebuilt
// body is not a copy of a stored document: it is the policy itself.
func bundlePolicyForDeployment(mandateDigest string, chain []Delegation, profile map[string]any, tools []ToolMapping, provenanceIndex, provenanceExemptions map[string]any, installable bool) (BundlePolicy, error) {
	if len(chain) == 0 {
		return BundlePolicy{}, errors.New("bundle policy: no delegation loaded")
	}
	leaf := chain[len(chain)-1]
	return BundlePolicy{
		MandateDigest:        mandateDigest,
		Subject:              leaf.Subject,
		ActorID:              stringField(leaf.Actor, "id"),
		ExpiresAt:            leaf.ExpiresAt,
		Constraints:          leaf.Constraints,
		Profile:              profile,
		Tools:                tools,
		ProvenanceIndex:      provenanceIndex,
		ProvenanceExemptions: provenanceExemptions,
		Installable:          installable,
	}, nil
}

// bundleInstallable reads the installable marker of a bundle document: absent
// means installable (the default state), and only an explicit false marks a
// draft. The marker is part of the signed policy body when false, so callers
// must feed it back into the rebuild rather than trust it on its own.
func bundleInstallable(doc map[string]any) (bool, error) {
	raw, ok := doc["installable"]
	if !ok {
		return true, nil
	}
	value, ok := raw.(bool)
	if !ok {
		return false, errors.New("installable must be a boolean")
	}
	return value, nil
}

// verifyBundleSignature enforces P1-R06 at load: the bundle must be signed,
// the signed policy must be the policy this gate is about to enforce, and
// every signature must verify under a trusted key. It returns the verified
// policy, including the signed chain position and approver-registry pin
// (P1-R08, P1-R11).
func verifyBundleSignature(bundlePath string, trustedKeyPaths []string, mandateDigest string, chain []Delegation, profile map[string]any, tools []ToolMapping) (BundlePolicy, error) {
	data, err := os.ReadFile(bundlePath)
	if err != nil {
		return BundlePolicy{}, err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return BundlePolicy{}, fmt.Errorf("bundle %s: %w", bundlePath, err)
	}
	doc := AsMap(value)
	signatures := signaturesFromMap(doc["signatures"])
	if len(signatures) == 0 {
		return BundlePolicy{}, fmt.Errorf("bundle %s is not signed (MD-E004)", bundlePath)
	}
	if len(trustedKeyPaths) == 0 {
		return BundlePolicy{}, errors.New("bundle signature verification needs at least one trusted key (bundle_trusted_keys)")
	}
	// The marker is read before verification because it is part of the body
	// being rebuilt; a flipped value changes the digest, so only the signed
	// value survives to the refusal below.
	installable, err := bundleInstallable(doc)
	if err != nil {
		return BundlePolicy{}, fmt.Errorf("bundle %s: %w", bundlePath, err)
	}
	version, err := intField(doc, "mandate_version")
	if err != nil {
		return BundlePolicy{}, fmt.Errorf("bundle %s: %w", bundlePath, err)
	}
	registry, err := registryRefFromDoc(doc["approver_registry"])
	if err != nil {
		return BundlePolicy{}, fmt.Errorf("bundle %s: %w", bundlePath, err)
	}
	policy, err := bundlePolicyForDeployment(mandateDigest, chain, profile, tools, AsMap(doc["provenance_index"]), AsMap(doc["provenance_exemptions"]), installable)
	if err != nil {
		return BundlePolicy{}, err
	}
	policy.MandateVersion = version
	policy.MandatePrevDigest = stringField(doc, "mandate_prev_digest")
	policy.ApproverRegistry = registry
	digest, err := policy.Digest()
	if err != nil {
		return BundlePolicy{}, err
	}
	if stored := stringField(doc, "bundle_digest"); stored != digest {
		return BundlePolicy{}, fmt.Errorf("bundle digest mismatch: the bundle records %s but the loaded policy digests to %s (MD-E004)", stored, digest)
	}
	var trusted []string
	for _, path := range trustedKeyPaths {
		keyData, err := os.ReadFile(path)
		if err != nil {
			return BundlePolicy{}, err
		}
		trusted = append(trusted, string(keyData))
	}
	body := policy.Body()
	for i, signature := range signatures {
		if signature.Alg == "" || signature.Kid == "" || signature.Value == "" {
			return BundlePolicy{}, fmt.Errorf("bundle signature %d is incomplete (alg, kid and value are required)", i)
		}
		verified := false
		for _, key := range trusted {
			if VerifySignature(signature.Alg, key, body, signature.Value) {
				verified = true
				break
			}
		}
		if !verified {
			return BundlePolicy{}, fmt.Errorf("bundle signature %d (kid %q) does not verify under any trusted key (MD-E004)", i, signature.Kid)
		}
	}
	if !installable {
		return BundlePolicy{}, fmt.Errorf("bundle %s is a draft that is not installable (installable: false)", bundlePath)
	}
	return policy, nil
}
