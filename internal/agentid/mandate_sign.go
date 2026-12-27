package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// SignedMandateEnvelope is the signed form of a mandate document: the
// canonical mandate map plus one or more signatures over it (P1-R07).
// Signatures are ordered: signatures[0] is the mandate owner (the requester)
// and signatures[1] is the security approver of a widening change.
type SignedMandateEnvelope struct {
	Mandate    map[string]any     `json:"mandate"`
	Signatures []MandateSignature `json:"signatures"`
}

// MandateSignature is one signer's signature over the canonical mandate body.
// The embedded Signature carries {alg, kid, value}; kid is the signer key
// fingerprint, so the same key twice is the same signer. SignerPublic is
// self-describing material only: trust always comes from --trusted-signer.
type MandateSignature struct {
	Signature
	SignerPublic string `json:"signer_public,omitempty"`
}

// CompileOptions carries signing and version-chain policy into CompileMandate.
type CompileOptions struct {
	RequireSigned bool
	// PackDigest, when set, is stamped into the emitted gate config
	// (mcp.json pack_digest) and onto every receipt decision (R4
	// slice b). Operator supplies it from the applied pack's
	// PACK-DIGEST file; malformed shapes refuse compile.
	PackDigest string
	// TrustedSignerPubs is the ordered list of trusted signer public keys
	// (PEM). One is enough for a single-signature mandate; a widening change
	// needs two distinct ones (P1-R07).
	TrustedSignerPubs []string
	// PredecessorPath, when set, is the previous mandate version: compile
	// verifies the version chain (P1-R08) and classifies the change as
	// widening or narrowing before deciding how many signatures it needs.
	PredecessorPath string
	// TrustBaseline is the operator's configured trust anchors. A mandate
	// that inherits its trust (trust_source inherited) must match it exactly
	// (MD-E011); nil means no baseline is configured and inherited trust is
	// refused (fail closed).
	TrustBaseline *TrustBaseline
	// Draft accepts a policy-valid mandate without requiring trust
	// (P1-R01): the output records whether it is installable, and the gate
	// refuses a non-installable draft. Signing and version checks still run.
	Draft bool
	// BundleSigners sign the compiled bundle policy. Empty means the dev
	// compile signer alone; a widening change (P1-R07) requires at least two
	// distinct signers, because the gate refuses a widening bundle without
	// them.
	BundleSigners []Signer
	// P4 lifecycle deployment config stamped into mcp.json. Lifecycle store
	// directories require LifecycleTrustedKeys (JSON kid->public PEM) so the
	// loader can pin every store's verification keys (fail closed).
	KillSwitchDir        string
	BreakGlassDir        string
	RecertificationDir   string
	LifecycleTrustedKeys string
	// AttestationPath optionally names a pre-issued attestation JSON file
	// (e.g. from `agentid attest issue`) embedded instead of the dev attestor.
	AttestationPath string
	// P8-B: operator approver trust wiring stamped into mcp.json so the
	// loaded gate's trusted flag/keys/roles are predictable at compile time
	// (digest pin equivalence). Paths are made absolute like lifecycle dirs.
	TrustedApproverKeysPath  string
	TrustedApproverRolesPath string
	ApproverRegistrySource   string
	KeyPaths                 []string
	BrokerSecretDir          string
	StatusFilePath           string
	ShadowReportPath         string
}

// readMandateFile parses a mandate file (JSON, YAML subset, or signed
// JSON envelope) into a Mandate plus its envelope when present. The JSON path
// goes through the one strict decoder (P3-R07): a duplicate key is refused,
// never last-wins.
func readMandateFile(path string, data []byte) (Mandate, *SignedMandateEnvelope, error) {
	if isYAMLMandate(path, data) {
		parsed, err := parseMandateYAML(data)
		if err != nil {
			return Mandate{}, nil, err
		}
		return *parsed, nil, nil
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return Mandate{}, nil, fmt.Errorf("mandate: %w", err)
	}
	raw, ok := value.(map[string]any)
	if !ok {
		return Mandate{}, nil, errors.New("mandate: top level must be a JSON object")
	}
	if _, hasMandate := raw["mandate"]; hasMandate {
		if _, hasSignatures := raw["signatures"]; !hasSignatures {
			return Mandate{}, nil, errors.New("signed mandate envelope: signatures is required")
		}
		if inner, ok := raw["mandate"].(map[string]any); ok {
			if err := rejectUnknownV1MandateKeys(inner); err != nil {
				return Mandate{}, nil, err
			}
		}
		envRaw, err := json.Marshal(raw)
		if err != nil {
			return Mandate{}, nil, err
		}
		var env SignedMandateEnvelope
		if err := DecodeJSONInto(envRaw, &env); err != nil {
			return Mandate{}, nil, fmt.Errorf("signed mandate envelope: %w", err)
		}
		mandateRaw, err := json.Marshal(env.Mandate)
		if err != nil {
			return Mandate{}, nil, err
		}
		var mandate Mandate
		if err := DecodeJSONInto(mandateRaw, &mandate); err != nil {
			return Mandate{}, nil, fmt.Errorf("mandate: %w", err)
		}
		return mandate, &env, nil
	}
	if err := rejectUnknownV1MandateKeys(raw); err != nil {
		return Mandate{}, nil, err
	}
	var mandate Mandate
	if err := DecodeJSONInto(data, &mandate); err != nil {
		return Mandate{}, nil, fmt.Errorf("mandate: %w", err)
	}
	return mandate, nil, nil
}

// verifyMandateEnvelope verifies every signature over the one canonical
// mandate body and returns, per signature, the index of the trusted key that
// verified it. The body is derived once; each signature is checked against
// it. An empty signature list is "not signed", and one signature that
// verifies under no trusted key rejects the whole envelope: a bad extra
// signature is never ignored.
func verifyMandateEnvelope(env *SignedMandateEnvelope, trustedPubs []string) ([]int, error) {
	if env == nil || len(env.Signatures) == 0 {
		return nil, errors.New("mandate is not signed")
	}
	if len(trustedPubs) == 0 {
		return nil, errors.New("mandate signature verification needs at least one trusted signer key")
	}
	canonical, err := json.Marshal(env.Mandate)
	if err != nil {
		return nil, err
	}
	var mandate Mandate
	if err := json.Unmarshal(canonical, &mandate); err != nil {
		return nil, err
	}
	body, err := canonicalMandateMap(&mandate)
	if err != nil {
		return nil, err
	}
	matched := make([]int, len(env.Signatures))
	for i, sig := range env.Signatures {
		matched[i] = -1
		if sig.Alg == "" || sig.Kid == "" || sig.Value == "" {
			return nil, fmt.Errorf("mandate signature %d is incomplete (alg, kid and value are required)", i)
		}
		for j, pub := range trustedPubs {
			if VerifySignature(sig.Alg, pub, body, sig.Value) {
				matched[i] = j
				break
			}
		}
		if matched[i] < 0 {
			return nil, fmt.Errorf("mandate signature %d (kid %q) does not verify under any trusted signer", i, sig.Kid)
		}
	}
	return matched, nil
}

// checkWideningSignatures enforces P1-R07 on a widening change: at least two
// signatures, with every signer pairwise distinct. Signer identity is both
// the kid label and the trusted key that verified the signature; a collision
// on either is refused (MD-E007), so a re-labelled key cannot pass as a
// second approver.
func checkWideningSignatures(env *SignedMandateEnvelope, matchedTrusted []int) error {
	if env == nil || len(env.Signatures) < 2 {
		return fmt.Errorf("mandate widening requires two distinct signatures (mandate owner + security approver), got %d (MD-E006)", len(env.Signatures))
	}
	if len(matchedTrusted) != len(env.Signatures) {
		return errors.New("mandate widening: signatures were not verified against trusted keys")
	}
	for i := range env.Signatures {
		for j := i + 1; j < len(env.Signatures); j++ {
			if env.Signatures[i].Kid == env.Signatures[j].Kid || matchedTrusted[i] == matchedTrusted[j] {
				return errors.New("mandate widening: requester and approver must be distinct signers (MD-E007)")
			}
		}
	}
	return nil
}

// checkDistinctBundleSigners enforces the compile half of the gate's
// widening re-check (P1-R07): a widening bundle must be signed by at least two
// signers, pairwise distinct by kid and by public key, so the gate can verify
// two signatures from distinct keys (MD-E006/MD-E007).
func checkDistinctBundleSigners(signers []Signer) error {
	if len(signers) < 2 {
		return fmt.Errorf("mandate widening requires two distinct bundle signatures (mandate owner + security approver), got %d (MD-E006)", len(signers))
	}
	for i := range signers {
		pubI, err := signers[i].PublicKey(signers[i].Kid())
		if err != nil {
			return fmt.Errorf("mandate widening: bundle signer %d public key: %w", i, err)
		}
		for j := i + 1; j < len(signers); j++ {
			pubJ, err := signers[j].PublicKey(signers[j].Kid())
			if err != nil {
				return fmt.Errorf("mandate widening: bundle signer %d public key: %w", j, err)
			}
			if signers[i].Kid() == signers[j].Kid() || pubI == pubJ {
				return errors.New("mandate widening: requester and approver must be distinct bundle signers (MD-E007)")
			}
		}
	}
	return nil
}

// SignMandateFile signs the mandate at mandatePath with every PEM private key
// in signerPaths and writes the signed envelope JSON to outPath. The body is
// canonicalized once and every signer signs the same bytes, in the given
// order (signatures[0] is the owner).
func SignMandateFile(mandatePath string, signerPaths []string, outPath string) error {
	if len(signerPaths) == 0 {
		return errors.New("at least one signer is required")
	}
	data, err := os.ReadFile(mandatePath)
	if err != nil {
		return err
	}
	mandate, existing, err := readMandateFile(mandatePath, data)
	if err != nil {
		return err
	}
	if existing != nil {
		return errors.New("mandate is already signed")
	}
	if err := validateMandate(&mandate); err != nil {
		return err
	}
	canonical, err := canonicalMandateMap(&mandate)
	if err != nil {
		return err
	}
	env := SignedMandateEnvelope{Mandate: canonical}
	for _, signerPath := range signerPaths {
		privData, err := os.ReadFile(signerPath)
		if err != nil {
			return err
		}
		priv, err := ParsePrivatePEM(privData)
		if err != nil {
			return err
		}
		pubPEM, err := PublicPEMFromPrivate(priv)
		if err != nil {
			return err
		}
		signer, err := NewDevSigner(privData, pubPEM, KeyFingerprint(pubPEM))
		if err != nil {
			return err
		}
		sig, err := signer.Sign(canonical)
		if err != nil {
			return err
		}
		env.Signatures = append(env.Signatures, MandateSignature{Signature: sig, SignerPublic: string(pubPEM)})
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, append(out, '\n'), 0o644)
}
