package agentid

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyRotationPublishesOverlap(t *testing.T) {
	dir := t.TempDir()
	if err := RotateLocalKeys(dir, 3600); err != nil {
		t.Fatalf("first rotation: %v", err)
	}
	signer1, err := LoadRotatingSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	oldKid := signer1.Kid()
	payload := map[string]any{"hello": "world"}
	sigOld, err := signer1.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := RotateLocalKeys(dir, 3600); err != nil {
		t.Fatalf("second rotation: %v", err)
	}
	signer2, err := LoadRotatingSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	keys := signer2.PublicKeys()
	if len(keys) != 2 {
		t.Fatalf("overlap should publish 2 keys, got %d", len(keys))
	}
	oldPub, ok := keys[oldKid]
	if !ok {
		t.Fatal("old key not retained in overlap")
	}
	// Old signature must still verify during overlap.
	pubKey, err := ParsePublicPEM([]byte(oldPub))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := CanonicalJSON(payload)
	if !VerifyRaw(pubKey, data, sigOld.Value) {
		t.Fatal("old signature should verify during overlap")
	}
	// Also via VerifySignature helper with published material.
	if !VerifySignature(sigOld.Alg, oldPub, payload, sigOld.Value) {
		t.Fatal("VerifySignature failed for old key during overlap")
	}
}

func TestStaleKeyDeniedAfterOverlap(t *testing.T) {
	dir := t.TempDir()
	if err := RotateLocalKeys(dir, 3600); err != nil {
		t.Fatal(err)
	}
	s1, _ := LoadRotatingSigner(dir)
	oldKid := s1.Kid()
	payload := map[string]any{"hello": "world"}
	sigOld, _ := s1.Sign(payload)

	if err := RotateLocalKeys(dir, 3600); err != nil {
		t.Fatal(err)
	}
	s2, _ := LoadRotatingSigner(dir)
	newKid := s2.Kid()
	keysDuringOverlap := s2.PublicKeys()
	if len(keysDuringOverlap) != 2 {
		t.Fatalf("overlap keys = %d", len(keysDuringOverlap))
	}
	// Simulate end of overlap: remove retired files, publish only new key.
	retiredDir := filepath.Join(dir, "retired")
	entries, _ := os.ReadDir(retiredDir)
	for _, e := range entries {
		_ = os.Remove(filepath.Join(retiredDir, e.Name()))
	}
	s3, err := LoadRotatingSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	onlyNew := s3.PublicKeys()
	if len(onlyNew) != 1 || onlyNew[newKid] == "" {
		t.Fatalf("only new key should remain, got %+v", onlyNew)
	}
	if _, ok := onlyNew[oldKid]; ok {
		t.Fatal("stale key should not be published after overlap")
	}
	// Old signature must now be denied (kid not published).
	if _, ok := onlyNew[sigOld.Kid]; ok {
		t.Fatal("old kid still published after overlap")
	}
	// Direct stale check: VerifyReceiptExternal style — kid not in published set => denied.
	if _, ok := onlyNew[oldKid]; ok {
		t.Fatal("stale key still present")
	}
}
