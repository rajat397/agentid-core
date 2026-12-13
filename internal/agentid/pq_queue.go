package agentid

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Durable async-PQ queue (design §4.1/D3): when the PQ leg is deferred,
// the primary-signed receipt is written to pq_queue_dir before the gate
// proceeds. A drain (in-process when the PQ signer is available, or the
// `agentid pq drain` CLI during signer-down recovery) attaches the
// ML-DSA-65 signature and emits an attestation record bound to the
// unchanged receipt id. Entries are only removed after a clean attach;
// error rows always re-run.

// EnqueuePQLeg atomically and durably writes one receipt to the queue
// (temp file in the same dir, fsync, rename, dir fsync).
func EnqueuePQLeg(queueDir string, receipt Receipt) error {
	if queueDir == "" {
		return fmt.Errorf("pq queue: no queue directory configured")
	}
	if receipt.ID == "" {
		return fmt.Errorf("pq queue: receipt has no id")
	}
	hash, err := receipt.Hash()
	if err != nil {
		return err
	}
	if receipt.ID != "rcp_"+hash {
		return fmt.Errorf("pq queue: receipt id does not match its body digest")
	}
	if err := os.MkdirAll(queueDir, 0o700); err != nil {
		return err
	}
	data, err := CanonicalJSON(receipt.ToMap())
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(queueDir, ".pq-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(queueDir, receipt.ID+".json")); err != nil {
		return err
	}
	return syncDir(queueDir)
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

// RemovePQLeg deletes one queue entry (clean completion only).
func RemovePQLeg(queueDir, receiptID string) error {
	err := os.Remove(filepath.Join(queueDir, receiptID+".json"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// LoadPQQueue reads every queued receipt in id order. It is strict: a
// corrupt entry is an error here (DrainPQQueue isolates instead).
func LoadPQQueue(queueDir string) ([]Receipt, error) {
	entries, err := queueEntries(queueDir)
	if err != nil {
		return nil, err
	}
	receipts := make([]Receipt, 0, len(entries))
	for _, name := range entries {
		receipt, err := readQueueEntry(queueDir, name)
		if err != nil {
			return nil, err
		}
		receipts = append(receipts, receipt)
	}
	return receipts, nil
}

func queueEntries(queueDir string) ([]string, error) {
	dirEntries, err := os.ReadDir(queueDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range dirEntries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, nil
}

func readQueueEntry(queueDir, name string) (Receipt, error) {
	data, err := os.ReadFile(filepath.Join(queueDir, name))
	if err != nil {
		return Receipt{}, err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return Receipt{}, fmt.Errorf("pq queue entry %s: %w", name, err)
	}
	return ReceiptFromMap(AsMap(value)), nil
}

// DrainPQQueue attaches the PQ leg to every queued receipt. Completed
// entries (PQ already present) are removed without emission; per-entry
// errors are isolated, reported, and the entry is kept for a later run.
// emit (optional) receives the receipt and the public key of the attached
// signature before removal, e.g. to append a self-contained attestation.
// A cross-process lock (.drain.lock, O_EXCL; taken over when stale) makes
// concurrent wrapper and CLI drains attest each entry exactly once.
func DrainPQQueue(queueDir string, signer Signer, emit func(Receipt, string) error) (attached, skipped, failed int, errs []string) {
	if err := os.MkdirAll(queueDir, 0o700); err != nil {
		return 0, 0, 1, []string{err.Error()}
	}
	lockPath := filepath.Join(queueDir, ".drain.lock")
	acquire := func() (*os.File, error) {
		return os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	}
	lock, lockErr := acquire()
	if os.IsExist(lockErr) {
		// A crashed drainer must not block the queue forever.
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > 10*time.Minute {
			_ = os.Remove(lockPath)
			lock, lockErr = acquire()
		}
	}
	if lockErr != nil {
		if os.IsExist(lockErr) {
			// Not an empty queue: report it so automation never reads the
			// zeros as "nothing left to drain".
			return 0, 0, 1, []string{"pq drain: another drain is active (lock held)"}
		}
		return 0, 0, 1, []string{lockErr.Error()}
	}
	token := fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())
	if _, err := lock.WriteString(token); err != nil {
		lock.Close()
		return 0, 0, 1, []string{err.Error()}
	}
	lock.Close()
	defer func() {
		// Remove only our own lock: a stale-takeover successor's lock
		// must survive this drainer's exit.
		if data, err := os.ReadFile(lockPath); err == nil && strings.TrimSpace(string(data)) == token {
			_ = os.Remove(lockPath)
		}
	}()
	names, err := queueEntries(queueDir)
	if err != nil {
		return 0, 0, 1, []string{err.Error()}
	}
	for _, name := range names {
		receipt, err := readQueueEntry(queueDir, name)
		if err != nil {
			failed++
			errs = append(errs, err.Error())
			continue
		}
		if PQLegPresent(receipt) {
			// Remove the entry that was actually read, never by embedded id.
			if err := os.Remove(filepath.Join(queueDir, name)); err != nil && !os.IsNotExist(err) {
				failed++
				errs = append(errs, err.Error())
				continue
			}
			skipped++
			continue
		}
		if err := AttachPQLeg(&receipt, signer); err != nil {
			failed++
			errs = append(errs, fmt.Sprintf("pq queue entry %s: %v", name, err))
			continue
		}
		if emit != nil {
			publicKey := ""
			if keys := signer.PublicKeys(); keys != nil {
				publicKey = keys[signer.Kid()]
			}
			if err := emit(receipt, publicKey); err != nil {
				failed++
				errs = append(errs, fmt.Sprintf("pq queue entry %s: attestation: %v", name, err))
				continue
			}
		}
		if err := os.Remove(filepath.Join(queueDir, name)); err != nil && !os.IsNotExist(err) {
			failed++
			errs = append(errs, err.Error())
			continue
		}
		attached++
	}
	return attached, skipped, failed, errs
}

// AppendPQAttestation appends one fsynced JSONL attestation record for a
// late-attached PQ signature. The record names the receipt id and body
// digest it binds to; the signature itself is excluded from the receipt
// body, so the id is unchanged.
func AppendPQAttestation(path string, receipt Receipt, publicKey string) error {
	var leg Signature
	for _, signature := range receipt.Signatures {
		if signature.Alg == AlgMLDSA65 {
			leg = signature
		}
	}
	if leg.Alg == "" {
		return fmt.Errorf("pq attestation: receipt %s has no PQ signature", receipt.ID)
	}
	hash, err := receipt.Hash()
	if err != nil {
		return err
	}
	record := map[string]any{
		"receipt_id":     receipt.ID,
		"body_digest":    hash,
		"alg":            leg.Alg,
		"kid":            leg.Kid,
		"public_key":     publicKey,
		"signature":      leg.Value,
		"attached_at":    dateTimeNow().Format(timeLayout),
		"schema_version": 1,
	}
	line, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(append(line, '\n')); err != nil {
		return err
	}
	return file.Sync()
}
