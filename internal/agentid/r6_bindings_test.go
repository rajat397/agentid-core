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

// R6/D-05 falsifier: appending past the size threshold compacts inline
// — expired lines are rewritten away, live bindings survive.
func TestBindingsCompactionKeepsLive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bindings.jsonl")
	var sb strings.Builder
	for i := 0; i < 3000; i++ {
		sb.WriteString(`{"digest":"old` + strings.Repeat("x", 8) + `","nonce":"oldn","delegation_id":"d","expires_at":"2020-01-01T00:00:00Z"}` + "\n")
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	w := &MCPWrapper{attFile: path}
	live := AttestationBinding{Digest: "live1", Nonce: "n1", DelegationID: "dlg1",
		ExpiresAt: time.Now().Add(time.Hour)}
	if err := w.appendAttestationBindingsLocked([]AttestationBinding{live}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(path)
	if after.Size() >= before.Size() {
		t.Fatalf("compaction must shrink file: before=%d after=%d", before.Size(), after.Size())
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "live1") {
		t.Fatalf("live binding lost in compaction:\n%s", data)
	}
	if strings.Contains(string(data), "2020-01-01") {
		t.Fatalf("expired lines must be compacted away:\n%.200s", data)
	}
}

// P2-3 falsifier: startup load/compaction holds the cross-process
// file lock — while a peer holds it, load blocks; after release it
// completes and compacts.
func TestStartupLoadBlocksOnPeerLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bindings.jsonl")
	live := `{"digest":"live1","nonce":"n1","delegation_id":"d","expires_at":"2999-01-01T00:00:00Z"}` + "\n"
	stale := `{"digest":"old","nonce":"o","delegation_id":"d","expires_at":"2020-01-01T00:00:00Z"}` + "\n"
	if err := os.WriteFile(path, []byte(stale+live), 0o600); err != nil {
		t.Fatal(err)
	}
	lockFile, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	if err := lockFileExclusive(lockFile); err != nil {
		t.Fatal(err)
	}
	w := &MCPWrapper{attFile: path}
	done := make(chan error, 1)
	go func() { done <- w.loadAttestationBindings() }()
	select {
	case err := <-done:
		t.Fatalf("startup load must block on peer lock, returned %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := unlockFile(lockFile); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("startup load did not complete after lock release")
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "2020-01-01") || !strings.Contains(string(data), "live1") {
		t.Fatalf("startup compaction wrong: %s", data)
	}
}
