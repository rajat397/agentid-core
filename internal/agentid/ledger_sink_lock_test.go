package agentid

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// P12-R09: the cross-process flock is released after the durable file
// append, so a slow webhook cannot stall another writer.
func TestLedgerSinkFlockReleasedBeforeWebhook(t *testing.T) {
	dir := t.TempDir()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1200 * time.Millisecond)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer slow.Close()
	signer, _ := newSigner(t, "sink_flock_signer")
	a := &Ledger{SinkDir: dir, WebhookURL: slow.URL}
	b := &Ledger{SinkDir: dir}
	r1 := p12SinkReceipt(t, signer, "slow-webhook", stringsRepeatedZero, true)
	r1Head := p12HeadHash(t, r1) // computed before Append mutates r1 (ID assignment)
	doneA := make(chan error, 1)
	go func() { doneA <- a.Append(r1) }()
	// A holds l.mu+flock only until its file append; B must not wait for
	// A's webhook (~1.2s).
	time.Sleep(200 * time.Millisecond)
	started := time.Now()
	r2 := p12SinkReceipt(t, signer, "concurrent", r1Head, true)
	if err := b.Append(r2); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > 800*time.Millisecond {
		t.Fatalf("B append blocked %v behind A's webhook (flock held across network I/O)", elapsed)
	}
	if err := <-doneA; err != nil {
		t.Fatal(err)
	}
}

// P12-R09: a torn sink tail fails closed (CN-E006) rather than adopting
// garbage, and divergence by linkage is detected.
func TestLedgerSinkTornTailFailsClosed(t *testing.T) {
	dir := t.TempDir()
	signer, _ := newSigner(t, "sink_torn_signer")
	a := &Ledger{SinkDir: dir}
	r1 := p12SinkReceipt(t, signer, "one", stringsRepeatedZero, true)
	if err := a.Append(r1); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "receipts.jsonl"), os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"id":"rcp_torn","prev_hash":"`); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	b := &Ledger{SinkDir: dir}
	r2 := p12SinkReceipt(t, signer, "two", p12HeadHash(t, r1), true)
	if err := b.Append(r2); err == nil || !strings.Contains(err.Error(), "CN-E006") {
		t.Fatalf("torn tail append = %v, want CN-E006 fail-closed", err)
	}
}

// P12-R09: concurrent appends from two instances (separate fds contend on
// flock) with append-only retries produce one continuous chain.
func TestLedgerSinkConcurrentTwoInstances(t *testing.T) {
	dir := t.TempDir()
	signer, _ := newSigner(t, "sink_race_signer")
	ledgers := []*Ledger{{SinkDir: dir}, {SinkDir: dir}}
	appendWithRetry := func(l *Ledger, action string) error {
		for attempt := 0; attempt < 40; attempt++ {
			head := stringsRepeatedZero
			// Fresh head view: sync happens inside Append; seed prev from
			// a fresh sink read via a throwaway load.
			if loaded, err := LoadLedgerFromSinkDir(dir); err == nil && len(loaded.Receipts) > 0 {
				head = p12HeadHash(t, loaded.Receipts[len(loaded.Receipts)-1])
			}
			r := p12SinkReceipt(t, signer, action, head, true)
			err := l.Append(r)
			if err == nil {
				return nil
			}
			if !strings.Contains(err.Error(), "CN-E006") {
				return err
			}
		}
		t.Fatal("append retries exhausted")
		return nil
	}
	var wg sync.WaitGroup
	for _, l := range ledgers {
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(l *Ledger) {
				defer wg.Done()
				_ = appendWithRetry(l, "race")
			}(l)
		}
	}
	wg.Wait()
	loaded, err := LoadLedgerFromSinkDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Receipts) != 16 {
		t.Fatalf("loaded %d receipts, want 16", len(loaded.Receipts))
	}
	if problems := loaded.VerifyChain(signer.PublicKeys()); len(problems) != 0 {
		t.Fatalf("two-instance race chain broken: %v", problems)
	}
}

// P12-R09: a head-hash failure in Append must not leak the flock — a second
// instance can still append afterwards.
func TestLedgerSinkFlockNotLeakedOnHeadHashError(t *testing.T) {
	dir := t.TempDir()
	signer, _ := newSigner(t, "sink_leak_signer")
	good := &Ledger{SinkDir: dir}
	r1 := p12SinkReceipt(t, signer, "one", stringsRepeatedZero, true)
	if err := good.Append(r1); err != nil {
		t.Fatal(err)
	}
	// Ledger B has a corrupt in-memory head (unhashable decision value).
	bad := &Ledger{SinkDir: dir, Receipts: []*Receipt{{
		Decision: map[string]any{"bad": make(chan int)},
	}}}
	r2 := p12SinkReceipt(t, signer, "two", p12HeadHash(t, r1), true)
	if err := bad.Append(r2); err == nil {
		t.Fatal("append with unhashable head succeeded")
	}
	// Flock must be free: a fresh instance appends cleanly.
	c := &Ledger{SinkDir: dir}
	r3 := p12SinkReceipt(t, signer, "three", p12HeadHash(t, r1), true)
	if err := c.Append(r3); err != nil {
		t.Fatalf("append after head-hash error blocked/failed (flock leaked?): %v", err)
	}
}

// P12-R09: same-count sink divergence is detected by prefix identity.
func TestLedgerSinkPrefixDivergenceDetected(t *testing.T) {
	dir := t.TempDir()
	signerA, _ := newSigner(t, "sink_div_a")
	signerB, _ := newSigner(t, "sink_div_b")
	a := &Ledger{SinkDir: dir}
	r1 := p12SinkReceipt(t, signerA, "one", stringsRepeatedZero, true)
	if err := a.Append(r1); err != nil {
		t.Fatal(err)
	}
	// Tamper: replace the sink line with a different valid receipt.
	forged := p12SinkReceipt(t, signerB, "forged", stringsRepeatedZero, true)
	line, err := CanonicalJSON(forged.ToMap())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "receipts.jsonl"), append(line, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	r2 := p12SinkReceipt(t, signerA, "two", p12HeadHash(t, r1), true)
	if err := a.Append(r2); err == nil || !strings.Contains(err.Error(), "CN-E006") {
		t.Fatalf("diverged prefix append = %v, want CN-E006", err)
	}
}
