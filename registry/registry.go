package registry

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"sync"
)

// RegistryEntry is one subject's revocation state in the single-writer registry.
type RegistryEntry struct {
	SubjectID    string `json:"subject_id"`
	DelegationID string `json:"delegation_id"`
	StatusIdx    int    `json:"status_idx"`
	Revoked      bool   `json:"revoked"`
	UpdatedAt    string `json:"updated_at"`
}

// Registry is the read side of the revocation authority ledger.
type Registry interface {
	Entries() ([]RegistryEntry, error)
}

// FileRegistry is a stdlib, append-only, single-writer implementation. Each
// mutation is one JSON line; a process-local mutex serializes writers.
type FileRegistry struct {
	mu      sync.RWMutex
	path    string
	entries map[string]RegistryEntry
}

// OpenFileRegistry opens or creates a file-backed registry.
func OpenFileRegistry(path string) (*FileRegistry, error) {
	registry := &FileRegistry{path: path, entries: map[string]RegistryEntry{}}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return registry, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var entry RegistryEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			return nil, err
		}
		registry.entries[entry.SubjectID] = entry
	}
	return registry, scanner.Err()
}

// Entries returns a snapshot of current registry state.
func (r *FileRegistry) Entries() ([]RegistryEntry, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RegistryEntry, 0, len(r.entries))
	for _, entry := range r.entries {
		out = append(out, entry)
	}
	return out, nil
}
