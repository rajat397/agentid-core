package agentid

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func p12SinkReceipt(t *testing.T, signer *DevSigner, action, prev string, sign bool) *Receipt {
	t.Helper()
	receipt := &Receipt{
		IssuedAt:     time.Now().UTC().Format(timeLayout),
		Fleet:        "marketing",
		Actor:        map[string]any{"agent_id": "a1"},
		DelegationID: "dlg_test",
		Action:       action,
		Resource:     map[string]any{"system": "sys"},
		Decision:     map[string]any{"result": "denied"},
		Outcome:      map[string]any{"status": "blocked"},
		ActionType:   "observed",
		PrevHash:     prev,
		SignatureAlg: "ES256",
	}
	if sign {
		sig, err := signer.Sign(receipt.Body())
		if err != nil {
			t.Fatal(err)
		}
		receipt.Signature = &sig
	}
	return receipt
}

func p12HeadHash(t *testing.T, receipt *Receipt) string {
	t.Helper()
	hash, err := receipt.Hash()
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

// P12-R09/CN-E006: two sink-backed ledgers (simulating two processes)
// never fork. Signed stale appends conflict (retry append only, with a
// fresh head + re-sign); unsigned stale appends adopt the synced head.
func TestLedgerSinkTwoInstancesChainContinues(t *testing.T) {
	dir := t.TempDir()
	signer, _ := newSigner(t, "sink_lock_signer")
	a := &Ledger{SinkDir: dir}
	b := &Ledger{SinkDir: dir}
	r1 := p12SinkReceipt(t, signer, "one", stringsRepeatedZero, true)
	if err := a.Append(r1); err != nil {
		t.Fatal(err)
	}
	// B signed over a stale head: must conflict, never fork.
	stale := p12SinkReceipt(t, signer, "two", stringsRepeatedZero, true)
	if err := b.Append(stale); err == nil || !strings.Contains(err.Error(), "CN-E006") {
		t.Fatalf("signed stale append = %v, want CN-E006 conflict", err)
	}
	// Retry append only: fresh head, re-signed.
	r2 := p12SinkReceipt(t, signer, "two", p12HeadHash(t, r1), true)
	if err := b.Append(r2); err != nil {
		t.Fatalf("retry append via B failed: %v", err)
	}
	// A stale again (prev=r1): conflict; unsigned adoption path works.
	staleUnsigned := p12SinkReceipt(t, signer, "three", p12HeadHash(t, r1), false)
	staleUnsigned.SignatureAlg = ""
	if err := a.Append(staleUnsigned); err != nil {
		t.Fatalf("unsigned stale append should adopt head: %v", err)
	}
	if staleUnsigned.PrevHash != p12HeadHash(t, r2) {
		t.Fatalf("unsigned adoption prev = %q, want %q", staleUnsigned.PrevHash, p12HeadHash(t, r2))
	}
	loaded, err := LoadLedgerFromSinkDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Receipts) != 3 {
		t.Fatalf("loaded %d receipts, want 3", len(loaded.Receipts))
	}
	for _, problem := range loaded.VerifyChain(signer.PublicKeys()) {
		if !strings.Contains(problem, "missing primary signature") && !strings.Contains(problem, "signature_alg empty") {
			t.Fatalf("multi-instance sink chain broken beyond unsigned receipt: %v", loaded.VerifyChain(signer.PublicKeys()))
		}
	}
}

// P12-R09: concurrent in-process unsigned appends serialize (mutex +
// adoption) into one continuous chain.
func TestLedgerConcurrentAppendsSerialize(t *testing.T) {
	dir := t.TempDir()
	signer, _ := newSigner(t, "sink_conc_signer")
	ledger := &Ledger{SinkDir: dir}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := p12SinkReceipt(t, signer, "act", stringsRepeatedZero, false)
			r.SignatureAlg = ""
			errs <- ledger.Append(r)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent append failed: %v", err)
		}
	}
	loaded, err := LoadLedgerFromSinkDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Receipts) != 16 {
		t.Fatalf("loaded %d receipts, want 16", len(loaded.Receipts))
	}
	prev := stringsRepeatedZero
	for i, receipt := range loaded.Receipts {
		if receipt.PrevHash != prev {
			t.Fatalf("receipt %d prev=%q, want chain head %q (fork)", i, receipt.PrevHash, prev)
		}
		prev = p12HeadHash(t, receipt)
	}
}
