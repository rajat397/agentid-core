package agentid

import (
	"fmt"
	"os"
	"path/filepath"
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
	return nil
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
