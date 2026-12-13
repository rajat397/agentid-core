package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// RotateLocalKeys creates or rotates a local keypair in dir. First call
// creates current.pem; subsequent calls move current.pem to retired/<kid>.pem
// and generate a fresh current.pem. Retired keys are published during the
// overlap window (overlapSeconds from rotation time); after expiry they are
// no longer loaded. Operators may also delete retired files early to end
// overlap. Overlap is enforced via retired/<kid>.expires_at.
func RotateLocalKeys(dir string, overlapSeconds int) error {
	return RotateLocalKeysWithRecord(dir, overlapSeconds, "", "")
}

// RotateLocalKeysWithRecord rotates like RotateLocalKeys and additionally
// writes a signed rotation record (retired/<kid>.rotation.json) capturing
// the ceremony: old/new kid, overlap boundary, operator, reason, and the
// successor public key, signed by the successor key itself.
func RotateLocalKeysWithRecord(dir string, overlapSeconds int, operator, reason string) error {
	if err := os.MkdirAll(filepath.Join(dir, "retired"), 0o755); err != nil {
		return err
	}
	currentPath := filepath.Join(dir, "current.pem")
	currentPubPath := filepath.Join(dir, "current.pub")
	if _, err := os.Stat(currentPath); os.IsNotExist(err) {
		priv, pub, err := GenerateKeyPair()
		if err != nil {
			return err
		}
		if err := writeAtomicFile(currentPath, priv, 0o600); err != nil {
			return err
		}
		if err := writeAtomicFile(currentPubPath, pub, 0o644); err != nil {
			return err
		}
		return nil
	} else if err != nil {
		return err
	}
	// Rotate: archive current under its kid.
	privData, err := os.ReadFile(currentPath)
	if err != nil {
		return err
	}
	pubData, err := os.ReadFile(currentPubPath)
	if err != nil {
		return err
	}
	kid := KeyFingerprint(pubData)
	retiredPriv := filepath.Join(dir, "retired", kid+".pem")
	if err := writeAtomicFile(retiredPriv, privData, 0o600); err != nil {
		return err
	}
	if overlapSeconds > 0 {
		expiresAt := time.Now().Add(time.Duration(overlapSeconds) * time.Second).UTC().Format(time.RFC3339)
		expiresPath := filepath.Join(dir, "retired", kid+".expires_at")
		if err := writeAtomicFile(expiresPath, []byte(expiresAt), 0o644); err != nil {
			return err
		}
	}
	// retired public key is derived on load; no separate *.pub file.
	newPriv, newPub, err := GenerateKeyPair()
	if err != nil {
		return err
	}
	if err := writeAtomicFile(currentPath, newPriv, 0o600); err != nil {
		return err
	}
	if err := writeAtomicFile(currentPubPath, newPub, 0o644); err != nil {
		return err
	}
	newKid := KeyFingerprint(newPub)
	record := RotationRecord{
		SchemaVersion:   1,
		RetiredKid:      kid,
		SuccessorKid:    newKid,
		RotatedAt:       time.Now().UTC().Format(time.RFC3339),
		Operator:        operator,
		Reason:          reason,
		SuccessorPublic: string(newPub),
	}
	if overlapSeconds > 0 {
		record.OverlapUntil = time.Now().Add(time.Duration(overlapSeconds) * time.Second).UTC().Format(time.RFC3339)
	}
	successorSigner, err := NewDevSigner(newPriv, newPub, newKid)
	if err != nil {
		return err
	}
	signature, err := successorSigner.Sign(record.unsigned())
	if err != nil {
		return err
	}
	record.Signature = &signature
	recordData, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(filepath.Join(dir, "retired", kid+".rotation.json"), append(recordData, '\n'), 0o644)
}

// LoadRotatingSigner loads current.pem plus any retired/*.pem as a
// RotatingSigner. Current is the signing key; retired are verification-only
// during the overlap window. Overlap is enforced via retired/*.expires_at
// (written by RotateLocalKeys); callers may also delete retired files early
// to end overlap.
func LoadRotatingSigner(dir string) (*RotatingSigner, error) {
	currentPriv, err := os.ReadFile(filepath.Join(dir, "current.pem"))
	if err != nil {
		return nil, err
	}
	currentPub, err := os.ReadFile(filepath.Join(dir, "current.pub"))
	if err != nil {
		return nil, err
	}
	currentKid := KeyFingerprint(currentPub)
	current, err := NewDevSigner(currentPriv, currentPub, currentKid)
	if err != nil {
		return nil, err
	}
	signers := []Signer{current}
	retiredDir := filepath.Join(dir, "retired")
	entries, err := os.ReadDir(retiredDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if filepath.Ext(entry.Name()) != ".pem" {
			continue
		}
		// Enforce overlap window if an expires_at file exists.
		expiresPath := filepath.Join(retiredDir, entry.Name()[:len(entry.Name())-4]+".expires_at")
		if data, err := os.ReadFile(expiresPath); err == nil {
			if t, err := time.Parse(time.RFC3339, string(data)); err == nil && time.Now().After(t) {
				continue
			}
		}
		privData, err := os.ReadFile(filepath.Join(retiredDir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("retired key %s: %w", entry.Name(), err)
		}
		priv, err := ParsePrivatePEM(privData)
		if err != nil {
			return nil, fmt.Errorf("retired key %s: %w", entry.Name(), err)
		}
		pubPEM, err := PublicPEMFromPrivate(priv)
		if err != nil {
			return nil, fmt.Errorf("retired key %s: %w", entry.Name(), err)
		}
		kid := KeyFingerprint(pubPEM)
		signer, err := NewDevSigner(privData, pubPEM, kid)
		if err != nil {
			return nil, fmt.Errorf("retired key %s: %w", entry.Name(), err)
		}
		signers = append(signers, signer)
	}
	return NewRotatingSigner(signers)
}

// RotationRecord is the signed audit entry for one key rotation. The
// successor key signs it, so the record proves the holder of the new key
// authored the transition; the retired key's public material is derivable
// from its file.
type RotationRecord struct {
	SchemaVersion   int        `json:"schema_version"`
	RetiredKid      string     `json:"retired_kid"`
	SuccessorKid    string     `json:"successor_kid"`
	RotatedAt       string     `json:"rotated_at"`
	OverlapUntil    string     `json:"overlap_until,omitempty"`
	Operator        string     `json:"operator,omitempty"`
	Reason          string     `json:"reason,omitempty"`
	SuccessorPublic string     `json:"successor_public"`
	Signature       *Signature `json:"signature,omitempty"`
}

// unsigned is the signed payload, normalized through JSON so on-disk and
// in-memory forms sign identically.
func (r RotationRecord) unsigned() map[string]any {
	out := map[string]any{
		"schema_version":   r.SchemaVersion,
		"retired_kid":      r.RetiredKid,
		"successor_kid":    r.SuccessorKid,
		"rotated_at":       r.RotatedAt,
		"successor_public": r.SuccessorPublic,
	}
	if r.OverlapUntil != "" {
		out["overlap_until"] = r.OverlapUntil
	}
	if r.Operator != "" {
		out["operator"] = r.Operator
	}
	if r.Reason != "" {
		out["reason"] = r.Reason
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return out
	}
	value, err := DecodeJSON(raw)
	if err != nil {
		return out
	}
	return AsMap(value)
}

// verify checks the record is self-consistent and signed by the successor.
func (r RotationRecord) verify() error {
	if r.SchemaVersion != 1 {
		return fmt.Errorf("unsupported rotation record version %d", r.SchemaVersion)
	}
	if r.Signature == nil {
		return errors.New("rotation record is not signed")
	}
	if r.SuccessorPublic == "" || KeyFingerprint([]byte(r.SuccessorPublic)) != r.SuccessorKid {
		return errors.New("rotation record successor key does not match its kid")
	}
	if r.Signature.Kid != r.SuccessorKid {
		return fmt.Errorf("rotation record signed by %q, want successor %q", r.Signature.Kid, r.SuccessorKid)
	}
	if !VerifySignature(r.Signature.Alg, r.SuccessorPublic, r.unsigned(), r.Signature.Value) {
		return errors.New("rotation record signature invalid")
	}
	return nil
}

// RetiredKeyStatus is one retired key's overlap and record state.
type RetiredKeyStatus struct {
	Kid            string `json:"kid"`
	OverlapUntil   string `json:"overlap_until,omitempty"`
	OverlapActive  bool   `json:"overlap_active"`
	SuccessorKid   string `json:"successor_kid,omitempty"`
	RecordVerified bool   `json:"record_verified"`
	RecordError    string `json:"record_error,omitempty"`
}

// RotationStatusReport summarizes the key directory.
type RotationStatusReport struct {
	CurrentKid string             `json:"current_kid"`
	Retired    []RetiredKeyStatus `json:"retired"`
}

// RotationStatus inspects a keys directory: the current kid, and for each
// retired key its overlap window and whether its rotation record verifies.
func RotationStatus(dir string) (RotationStatusReport, error) {
	report := RotationStatusReport{}
	if currentPub, err := os.ReadFile(filepath.Join(dir, "current.pub")); err == nil {
		report.CurrentKid = KeyFingerprint(currentPub)
	} else if !os.IsNotExist(err) {
		return report, err
	}
	retiredDir := filepath.Join(dir, "retired")
	entries, err := os.ReadDir(retiredDir)
	if err != nil && !os.IsNotExist(err) {
		return report, err
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".pem" {
			continue
		}
		kid := entry.Name()[:len(entry.Name())-4]
		status := RetiredKeyStatus{Kid: kid}
		if data, err := os.ReadFile(filepath.Join(retiredDir, kid+".expires_at")); err == nil {
			until := strings.TrimSpace(string(data))
			status.OverlapUntil = until
			if parsed, err := time.Parse(time.RFC3339, until); err == nil && time.Now().Before(parsed) {
				status.OverlapActive = true
			}
		} else if os.IsNotExist(err) {
			// No expiry recorded: overlap stays open for verification.
			status.OverlapActive = true
		}
		if data, err := os.ReadFile(filepath.Join(retiredDir, kid+".rotation.json")); err == nil {
			var record RotationRecord
			if err := json.Unmarshal(data, &record); err != nil {
				status.RecordError = err.Error()
			} else {
				status.SuccessorKid = record.SuccessorKid
				if err := record.verify(); err != nil {
					status.RecordError = err.Error()
				} else if record.RetiredKid != kid {
					status.RecordError = fmt.Sprintf("record names retired kid %q", record.RetiredKid)
				} else {
					status.RecordVerified = true
				}
			}
		} else if !os.IsNotExist(err) {
			status.RecordError = err.Error()
		}
		report.Retired = append(report.Retired, status)
	}
	return report, nil
}
