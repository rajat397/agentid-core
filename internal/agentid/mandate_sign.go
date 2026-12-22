package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// SignedMandateEnvelope is the signed form of a mandate document:
// the canonical mandate map plus an ES256 signature by a mandate
// signer (kid "mandate_signer"). Compile verifies it when a trusted
// signer public key is supplied / required (§4.13 signing).
type SignedMandateEnvelope struct {
	Mandate      map[string]any `json:"mandate"`
	Signature    Signature      `json:"signature"`
	SignerPublic string         `json:"signer_public"`
}

// CompileOptions carries signing policy into CompileMandate.
type CompileOptions struct {
	RequireSigned    bool
	TrustedSignerPub string // PEM public key material
}

// readMandateFile parses a mandate file (JSON, YAML subset, or signed
// JSON envelope) into a Mandate plus its envelope when present.
func readMandateFile(path string, data []byte) (Mandate, *SignedMandateEnvelope, error) {
	if !isYAMLMandate(path, data) {
		var raw map[string]any
		if err := json.Unmarshal(data, &raw); err == nil {
			if _, hasMandate := raw["mandate"]; hasMandate {
				if _, hasSig := raw["signature"]; hasSig {
					if inner, ok := raw["mandate"].(map[string]any); ok {
						if err := rejectUnknownV1MandateKeys(inner); err != nil {
							return Mandate{}, nil, err
						}
					}
					envRaw, _ := json.Marshal(raw)
					var env SignedMandateEnvelope
					if err := json.Unmarshal(envRaw, &env); err != nil {
						return Mandate{}, nil, fmt.Errorf("signed mandate envelope: %w", err)
					}
					mandateRaw, err := json.Marshal(env.Mandate)
					if err != nil {
						return Mandate{}, nil, err
					}
					var mandate Mandate
					if err := json.Unmarshal(mandateRaw, &mandate); err != nil {
						return Mandate{}, nil, fmt.Errorf("mandate: %w", err)
					}
					return mandate, &env, nil
				}
			}
			if err := rejectUnknownV1MandateKeys(raw); err != nil {
				return Mandate{}, nil, err
			}
		}
	}
	var mandate Mandate
	if isYAMLMandate(path, data) {
		parsed, err := parseMandateYAML(data)
		if err != nil {
			return Mandate{}, nil, err
		}
		mandate = *parsed
	} else if err := json.Unmarshal(data, &mandate); err != nil {
		return Mandate{}, nil, fmt.Errorf("mandate: %w", err)
	}
	return mandate, nil, nil
}

// verifyMandateEnvelope checks a signed mandate envelope against a
// trusted signer public key: kid must be mandate_signer and the
// signature must verify over the canonical mandate map.
func verifyMandateEnvelope(env *SignedMandateEnvelope, trustedPub string) error {
	if env == nil {
		return errors.New("mandate is not signed")
	}
	if env.Signature.Kid != "mandate_signer" {
		return fmt.Errorf("mandate signed by unexpected kid %q (want mandate_signer)", env.Signature.Kid)
	}
	canonical, err := json.Marshal(env.Mandate)
	if err != nil {
		return err
	}
	var mandate Mandate
	if err := json.Unmarshal(canonical, &mandate); err != nil {
		return err
	}
	canonMap, err := canonicalMandateMap(&mandate)
	if err != nil {
		return err
	}
	if !VerifySignature(env.Signature.Alg, trustedPub, canonMap, env.Signature.Value) {
		return errors.New("mandate signature invalid under trusted signer")
	}
	return nil
}

// SignMandateFile signs the mandate at mandatePath with the PEM private
// key at signerPath and writes the signed envelope JSON to outPath.
func SignMandateFile(mandatePath, signerPath, outPath string) error {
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
	signer, err := NewDevSigner(privData, pubPEM, "mandate_signer")
	if err != nil {
		return err
	}
	canonical, err := canonicalMandateMap(&mandate)
	if err != nil {
		return err
	}
	sig, err := signer.Sign(canonical)
	if err != nil {
		return err
	}
	env := SignedMandateEnvelope{
		Mandate:      canonical,
		Signature:    sig,
		SignerPublic: string(pubPEM),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, append(out, '\n'), 0o644)
}
