package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func asyncActReceipt(t *testing.T, ledger *Ledger, queueDir string) (Receipt, Signer, ValidationResult, map[string]string) {
	t.Helper()
	signer, pub := newSigner(t, "async_agent")
	delegation, err := CreateDelegation(nil,
		map[string]any{"type": "human", "id": "usr"}, "agent",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	pq, err := NewPQSigner("pq-async")
	if err != nil {
		t.Fatal(err)
	}
	receipt, result, err := Act(ledger, []Delegation{delegation}, testAction(),
		ExampleProfile(), pub, ActOptions{Signer: signer, PQSigner: pq, PQAsync: true, PQQueueDir: queueDir})
	if err != nil {
		t.Fatal(err)
	}
	return *receipt, pq, result, map[string]string{signer.Kid(): string(pub)}
}

func TestActPQAsyncMintsPendingAndEnqueues(t *testing.T) {
	queueDir := t.TempDir()
	ledger := &Ledger{}
	receipt, pq, result, primaryKeys := asyncActReceipt(t, ledger, queueDir)
	if result.Outcome != "valid" {
		t.Skipf("test action is not valid under ExampleProfile (%s); async applies to allowed actions only", result.Outcome)
	}
	// P1 regression: the primary signature must cover the final body
	// (pending_pq status included), so the receipt verifies as
	// valid_primary_pq_pending end-to-end, never invalid and never plain valid.
	verdict := VerifyReceiptExternal(receipt, primaryKeys)
	if verdict.Verified || verdict.Verdict != "valid_primary_pq_pending" {
		t.Fatalf("async receipt verdict = %+v", verdict)
	}
	if stringField(receipt.Outcome, "status") != "pending_pq" {
		t.Fatalf("outcome status = %q, want pending_pq", stringField(receipt.Outcome, "status"))
	}
	if PQLegPresent(receipt) {
		t.Fatal("async receipt carries a synchronous PQ signature")
	}
	if !PQLegPending(receipt) {
		t.Fatal("async receipt not classified pending")
	}
	queued, err := LoadPQQueue(queueDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(queued) != 1 || queued[0].ID != receipt.ID {
		t.Fatalf("queue = %+v, want the minted receipt %s", queued, receipt.ID)
	}
	// The queued receipt survives restart and drains to a complete leg.
	attached, skipped, failed, errs := DrainPQQueue(queueDir, pq, func(r Receipt, pub string) error { return nil })
	if attached != 1 || skipped != 0 || failed != 0 || len(errs) != 0 {
		t.Fatalf("drain = %d/%d/%d %v", attached, skipped, failed, errs)
	}
	remaining, err := LoadPQQueue(queueDir)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("queue after drain = %d, %v", len(remaining), err)
	}
}

func TestPQQueueDrainIsolatesFailures(t *testing.T) {
	queueDir := t.TempDir()
	pq, err := NewPQSigner("pq-async")
	if err != nil {
		t.Fatal(err)
	}
	// One good entry, one corrupt entry.
	ledger := &Ledger{}
	signer, pub := newSigner(t, "async_agent")
	delegation, err := CreateDelegation(nil,
		map[string]any{"type": "human", "id": "usr"}, "agent",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	receipt, _, err := Act(ledger, []Delegation{delegation}, testAction(),
		ExampleProfile(), pub, ActOptions{Signer: signer, PQSigner: pq, PQAsync: true, PQQueueDir: queueDir})
	if err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(queueDir, "rcp_ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff.json")
	if err := os.WriteFile(corrupt, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var attested []string
	attached, _, failed, errs := DrainPQQueue(queueDir, pq, func(r Receipt, pub string) error {
		attested = append(attested, r.ID)
		return nil
	})
	if attached != 1 || failed != 1 || len(errs) != 1 {
		t.Fatalf("drain = attached %d failed %d errs %v", attached, failed, errs)
	}
	if len(attested) != 1 || attested[0] != receipt.ID {
		t.Fatalf("attested = %v", attested)
	}
	// Error rows always re-run: the corrupt entry is never marked done.
	if _, err := os.Stat(corrupt); err != nil {
		t.Fatalf("corrupt queue entry removed: %v", err)
	}
}

func TestPQQueueDrainSkipsCompleted(t *testing.T) {
	queueDir := t.TempDir()
	pq, err := NewPQSigner("pq-async")
	if err != nil {
		t.Fatal(err)
	}
	signer := durableReviewer(t)
	receipt := mintTestReceipt(t, signer, true)
	if err := AttachPQLeg(&receipt, pq); err != nil {
		t.Fatal(err)
	}
	if err := EnqueuePQLeg(queueDir, receipt); err != nil {
		t.Fatal(err)
	}
	attested := 0
	attached, skipped, failed, errs := DrainPQQueue(queueDir, pq, func(r Receipt, pub string) error { attested++; return nil })
	if attached != 0 || skipped != 1 || failed != 0 || len(errs) != 0 {
		t.Fatalf("drain = %d/%d/%d %v", attached, skipped, failed, errs)
	}
	if attested != 0 {
		t.Fatal("completed entry re-attested")
	}
	remaining, _ := LoadPQQueue(queueDir)
	if len(remaining) != 0 {
		t.Fatalf("completed entry left in queue: %d", len(remaining))
	}
}

func TestPQAysncConfigLoadsAndDrains(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := filepath.Join(dir, "mcp.json")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["pq_async"] = true
	doc["pq_queue_dir"] = filepath.Join(dir, "pqqueue")
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !wrapper.config.PQAsync || wrapper.config.PQQueueDir == "" {
		t.Fatalf("pq async config = %+v", wrapper.config)
	}
	// In-process drain: a queued pending receipt gets its PQ leg attached
	// and an attestation appended when the wrapper holds a PQ signer.
	pq, err := NewPQSigner("pq-drain")
	if err != nil {
		t.Fatal(err)
	}
	wrapper.config.PQSigner = pq
	queued := mintTestReceipt(t, durableReviewer(t), true)
	if err := EnqueuePQLeg(wrapper.config.PQQueueDir, queued); err != nil {
		t.Fatal(err)
	}
	wrapper.drainAsyncPQ()
	remaining, err := LoadPQQueue(wrapper.config.PQQueueDir)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("queue after in-process drain = %d, %v", len(remaining), err)
	}
	attest, err := os.ReadFile(filepath.Join(wrapper.config.PQQueueDir, "attached.jsonl"))
	if err != nil {
		t.Fatalf("attestation not written: %v", err)
	}
	if !strings.Contains(string(attest), queued.ID) {
		t.Fatalf("attestation does not name the receipt: %s", attest)
	}
	// pq_async without a queue dir refuses at load.
	doc["pq_queue_dir"] = ""
	patched, _ = json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMCPWrapper(configPath); err == nil {
		t.Fatal("pq_async without pq_queue_dir loaded")
	}
}

func TestPQDrainCLI(t *testing.T) {
	queueDir := t.TempDir()
	ledger := &Ledger{}
	if _, _, result, _ := asyncActReceipt(t, ledger, queueDir); result.Outcome != "valid" {
		t.Skipf("test action is not valid under ExampleProfile (%s)", result.Outcome)
	}
	pq, err := NewPQSigner("pq-cli")
	if err != nil {
		t.Fatal(err)
	}
	seedPath := filepath.Join(t.TempDir(), "pq.seed")
	if err := os.WriteFile(seedPath, PQSignerSeed(pq), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "attached.jsonl")
	stdout, errOut, code := runCLI(t, "pq", "drain", "--queue", queueDir, "--key", seedPath, "--kid", "pq-cli", "--out", outPath)
	if code != 0 {
		t.Fatalf("pq drain exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "attached 1") {
		t.Fatalf("drain summary missing:\n%s", stdout)
	}
	attestation, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal([]byte(strings.Split(strings.TrimSpace(string(attestation)), "\n")[0]), &record); err != nil {
		t.Fatalf("attestation not JSON: %v", err)
	}
	if stringField(record, "kid") != "pq-cli" || stringField(record, "receipt_id") == "" {
		t.Fatalf("attestation record = %v", record)
	}
	if _, _, code := runCLI(t, "pq", "drain"); code != 2 {
		t.Fatalf("missing args exit=%d want 2", code)
	}
}

func TestPQQueueDrainRemovesReadEntryByName(t *testing.T) {
	queueDir := t.TempDir()
	pq, err := NewPQSigner("pq-async")
	if err != nil {
		t.Fatal(err)
	}
	signer := durableReviewer(t)
	first := mintTestReceipt(t, signer, true)
	if err := EnqueuePQLeg(queueDir, first); err != nil {
		t.Fatal(err)
	}
	// Rename the entry so the filename no longer matches the embedded id.
	renamed := filepath.Join(queueDir, "renamed-entry.json")
	if err := os.Rename(filepath.Join(queueDir, first.ID+".json"), renamed); err != nil {
		t.Fatal(err)
	}
	second := mintTestReceipt(t, signer, true)
	second.PrevHash = stringsRepeatedZero
	second.Outcome = map[string]any{"status": "pending_pq"}
	secondHash, _ := second.Hash()
	second.ID = "rcp_" + secondHash
	if err := EnqueuePQLeg(queueDir, second); err != nil {
		t.Fatal(err)
	}
	attested := 0
	attached, _, failed, errs := DrainPQQueue(queueDir, pq, func(r Receipt, pub string) error { attested++; return nil })
	if attached != 2 || failed != 0 || len(errs) != 0 || attested != 2 {
		t.Fatalf("drain = %d attached, %d failed, attested %d, errs %v", attached, failed, attested, errs)
	}
	// The renamed entry must be gone (removed by the name it was read from).
	if _, err := os.Stat(renamed); !os.IsNotExist(err) {
		t.Fatalf("renamed entry left behind: %v", err)
	}
	remaining, err := LoadPQQueue(queueDir)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("queue after drain = %d, %v", len(remaining), err)
	}
}

func TestPQQueueDrainConcurrentSingleAttestation(t *testing.T) {
	queueDir := t.TempDir()
	pq, err := NewPQSigner("pq-async")
	if err != nil {
		t.Fatal(err)
	}
	receipt := mintTestReceipt(t, durableReviewer(t), true)
	if err := EnqueuePQLeg(queueDir, receipt); err != nil {
		t.Fatal(err)
	}
	attested := make(chan string, 4)
	emit := func(r Receipt, pub string) error {
		time.Sleep(50 * time.Millisecond) // widen the overlap window
		attested <- r.ID
		return nil
	}
	done := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		go func() {
			DrainPQQueue(queueDir, pq, emit)
			done <- struct{}{}
		}()
	}
	<-done
	<-done
	close(attested)
	count := 0
	for range attested {
		count++
	}
	if count != 1 {
		t.Fatalf("concurrent drains attested %d times, want exactly 1", count)
	}
}

func TestPQQueueDrainTakesOverStaleLock(t *testing.T) {
	queueDir := t.TempDir()
	pq, err := NewPQSigner("pq-async")
	if err != nil {
		t.Fatal(err)
	}
	receipt := mintTestReceipt(t, durableReviewer(t), true)
	if err := EnqueuePQLeg(queueDir, receipt); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(queueDir, ".drain.lock")
	if err := os.WriteFile(lockPath, []byte("crashed-holder"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(lockPath, old, old); err != nil {
		t.Fatal(err)
	}
	attested := 0
	attached, _, _, _ := DrainPQQueue(queueDir, pq, func(r Receipt, pub string) error { attested++; return nil })
	if attached != 1 || attested != 1 {
		t.Fatalf("stale lock not taken over: attached %d attested %d", attached, attested)
	}
}

func TestPQQueueDrainLockOwnership(t *testing.T) {
	queueDir := t.TempDir()
	pq, err := NewPQSigner("pq-async")
	if err != nil {
		t.Fatal(err)
	}
	receipt := mintTestReceipt(t, durableReviewer(t), true)
	if err := EnqueuePQLeg(queueDir, receipt); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(queueDir, ".drain.lock")
	emit := func(r Receipt, pub string) error {
		// Simulate a stale-lock takeover while this drain is still running.
		if err := os.Remove(lockPath); err != nil {
			return err
		}
		return os.WriteFile(lockPath, []byte("successor-token"), 0o600)
	}
	if attached, _, _, _ := DrainPQQueue(queueDir, pq, emit); attached != 1 {
		t.Fatalf("attached = %d", attached)
	}
	// The original drainer must not delete the successor's lock.
	data, err := os.ReadFile(lockPath)
	if err != nil || string(data) != "successor-token" {
		t.Fatalf("successor lock = %q, %v (original drainer deleted it)", data, err)
	}
	os.Remove(lockPath)
}

func TestPQQueueDrainBusyIsNotSilentSuccess(t *testing.T) {
	queueDir := t.TempDir()
	pq, err := NewPQSigner("pq-async")
	if err != nil {
		t.Fatal(err)
	}
	receipt := mintTestReceipt(t, durableReviewer(t), true)
	if err := EnqueuePQLeg(queueDir, receipt); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(queueDir, ".drain.lock")
	if err := os.WriteFile(lockPath, []byte("other-drain"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, failed, errs := DrainPQQueue(queueDir, pq, func(r Receipt, pub string) error { return nil })
	if failed != 1 || len(errs) != 1 {
		t.Fatalf("busy drain = failed %d errs %v (must not look like an empty queue)", failed, errs)
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("foreign fresh lock removed: %v", err)
	}
}
