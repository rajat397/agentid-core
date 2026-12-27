package agentid

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// R2 slice (a): per-principal taint state. Keys are principal-ref
// digests (the same pseudonymous principal identity receipts carry),
// never session ids — that is what makes a later session inherit an
// earlier session's labels. In-memory in this slice; durable replay is
// slice (b). Empty state (no observations) never triggers: only
// observed untrusted provenance blocks outward effects.

// taintPrincipalKey returns the pseudonymous digest of the leaf
// delegation's subject, or "" when no chain is configured.
func (w *MCPWrapper) taintPrincipalKey() string {
	if len(w.config.Chain) == 0 {
		return ""
	}
	leaf := w.config.Chain[len(w.config.Chain)-1]
	id := stringField(leaf.Subject, "id")
	if id == "" {
		return ""
	}
	return PseudonymousID(id)
}

func (w *MCPWrapper) observeTaint(key, provenance string) {
	if key == "" {
		return
	}
	w.taintMu.Lock()
	defer w.taintMu.Unlock()
	if w.taints == nil {
		w.taints = map[string]*ProvenanceTracker{}
	}
	tracker, ok := w.taints[key]
	if !ok {
		tracker = NewProvenanceTracker()
		w.taints[key] = tracker
	}
	tracker.Observe(provenance)
	w.persistTaintLocked()
}

// taintUntrusted reports whether the principal has observed untrusted
// provenance. No observations -> false (trusted-only sequence passes).
func (w *MCPWrapper) taintUntrusted(key string) bool {
	if w.taintLoadErr {
		return true // corrupt/unwritable store: fail closed (R2 slice b)
	}
	if key == "" {
		return false
	}
	w.taintMu.Lock()
	defer w.taintMu.Unlock()
	tracker, ok := w.taints[key]
	if !ok || tracker == nil || !tracker.observed {
		return false
	}
	return tracker.Value() == ProvenanceUntrusted
}

// --- R2 slice (b): durable store -------------------------------------
// One JSON file (taint.json) in the configured dir maps principal-ref
// digest -> {provenance, observed}. Rewritten atomically (tmp+rename,
// 0600) on every observation. A load failure sets taintLoadErr, which
// fails closed: every outward effect denies until the store is repaired.

type taintRecord struct {
	Provenance string `json:"provenance"`
	Observed   bool   `json:"observed"`
}

func (w *MCPWrapper) taintStorePath() string {
	if w.config.TaintStoreDir == "" {
		return ""
	}
	return filepath.Join(w.config.TaintStoreDir, "taint.json")
}

func (w *MCPWrapper) loadTaintStore() {
	path := w.taintStorePath()
	if path == "" {
		return
	}
	data, err := readBoundedFile(path, maxBundleBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return // fresh store
		}
		w.taintLoadErr = true
		return
	}
	var records map[string]taintRecord
	if err := json.Unmarshal(data, &records); err != nil {
		w.taintLoadErr = true
		return
	}
	w.taintMu.Lock()
	defer w.taintMu.Unlock()
	if w.taints == nil {
		w.taints = map[string]*ProvenanceTracker{}
	}
	for key, rec := range records {
		tracker := NewProvenanceTracker()
		if rec.Observed {
			tracker.Observe(rec.Provenance)
		}
		w.taints[key] = tracker
	}
}

// persistTaintLocked rewrites the store; caller holds taintMu. A write
// failure flips fail-closed (taintLoadErr) rather than losing taint.
func (w *MCPWrapper) persistTaintLocked() {
	path := w.taintStorePath()
	if path == "" {
		return
	}
	records := map[string]taintRecord{}
	for key, tracker := range w.taints {
		records[key] = taintRecord{Provenance: tracker.Value(), Observed: tracker.observed}
	}
	data, err := json.Marshal(records)
	if err != nil {
		w.taintLoadErr = true
		return
	}
	if err := os.MkdirAll(w.config.TaintStoreDir, 0o700); err != nil {
		w.taintLoadErr = true
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		w.taintLoadErr = true
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		w.taintLoadErr = true
	}
}
