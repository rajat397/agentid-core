package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// R6/D-04 falsifier: two wrappers (replicas) sharing one bindings file
// must not double-commit one attestation nonce. The second replica
// re-reads the file under lock and sees the first replica's commit.
func TestTwoReplicaSharedBindings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bindings.jsonl")
	b := AttestationBinding{Digest: "dg1", Nonce: "n1", DelegationID: "dlg1",
		ExpiresAt: time.Now().Add(time.Hour)}
	pend := func(w *MCPWrapper) {
		w.attMu.Lock()
		defer w.attMu.Unlock()
		if w.attested == nil {
			w.attested = map[string]attestationBinding{}
		}
		if w.attPending == nil {
			w.attPending = map[string]attestationBinding{}
		}
		w.attPending[attBindingKey(b.Digest, b.Nonce)] = attestationBinding{
			delegationID: "dlg1", expiresAt: b.ExpiresAt}
	}
	w1 := &MCPWrapper{attFile: path}
	w2 := &MCPWrapper{attFile: path}
	pend(w1)
	pend(w2)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errs[0] = w1.commitAttestations([]AttestationBinding{b}) }()
	go func() { defer wg.Done(); errs[1] = w2.commitAttestations([]AttestationBinding{b}) }()
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("replica %d commit: %v", i, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), `"nonce":"n1"`); got != 1 {
		t.Fatalf("bindings file must contain exactly one n1 line, got %d:\n%s", got, data)
	}
	// Cross-replica replay with a different delegation must refuse.
	bad := AttestationBinding{Digest: "dg1", Nonce: "n1", DelegationID: "dlg2",
		ExpiresAt: time.Now().Add(time.Hour)}
	w2.attMu.Lock()
	w2.attPending[attBindingKey(bad.Digest, bad.Nonce)] = attestationBinding{
		delegationID: "dlg2", expiresAt: bad.ExpiresAt}
	w2.attMu.Unlock()
	if err := w2.commitAttestations([]AttestationBinding{bad}); err == nil {
		t.Fatal("cross-replica conflicting commit must refuse")
	}
}
