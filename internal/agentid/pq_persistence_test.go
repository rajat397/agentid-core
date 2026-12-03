package agentid

import "testing"

func TestPQSignerPersistentRoundTrip(t *testing.T) {
	signer, err := NewPQSigner("pq_stable")
	if err != nil {
		t.Fatal(err)
	}
	seed := PQSignerSeed(signer)
	if len(seed) == 0 {
		t.Fatal("no seed")
	}
	restored, err := PQSignerFromSeed(seed, "pq_stable")
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"hello": "world"}
	sig, err := restored.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifySignature(AlgMLDSA65, signer.PublicKeys()["pq_stable"], payload, sig.Value) {
		t.Fatal("restored PQ key does not verify against original public")
	}
	// Original public == restored public (stable across reconstruction)
	if signer.PublicKeys()["pq_stable"] != restored.PublicKeys()["pq_stable"] {
		t.Fatal("PQ public key not stable across reconstruction")
	}
}

func TestLoadOrCreatePQSignerSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/pq.key"
	s1, err := LoadOrCreatePQSigner(path, "pq_team")
	if err != nil {
		t.Fatal(err)
	}
	pub1 := s1.PublicKeys()["pq_team"]
	s2, err := LoadOrCreatePQSigner(path, "pq_team")
	if err != nil {
		t.Fatal(err)
	}
	pub2 := s2.PublicKeys()["pq_team"]
	if pub1 != pub2 {
		t.Fatal("PQ key not durable across restarts")
	}
	if !VerifySignature(AlgMLDSA65, pub1, map[string]any{"x": "y"}, mustSignPQ(t, s2)) {
		t.Fatal("durable PQ key does not verify")
	}
	// Sanity: raw seed non-empty for ML-DSA-65.
	if len(PQSignerSeed(s1)) == 0 {
		t.Fatal("empty seed")
	}
}

func mustSignPQ(t *testing.T, s Signer) string {
	t.Helper()
	sig, err := s.Sign(map[string]any{"x": "y"})
	if err != nil {
		t.Fatal(err)
	}
	return sig.Value
}
