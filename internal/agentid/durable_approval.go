package agentid

import (
	"os"
	"path/filepath"
	"sync"
)

// DurableApprovalStore persists single-use approval consumption atomically on a
// shared local filesystem. In-memory ApprovalWorkflow + this store = durable
// replay rejection for consumed approvals; not exactly-once downstream; no
// network/crash absolute; approval authenticity is separate (signed approvals).
type DurableApprovalStore struct {
	mu   sync.Mutex
	Dir  string
}

func NewDurableApprovalStore(dir string) *DurableApprovalStore {
	return &DurableApprovalStore{Dir: dir}
}

// ConsumeKey atomically marks key used once across restart/process on local FS.
func (s *DurableApprovalStore) ConsumeKey(key string) bool {
	if key == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return false
	}
	marker := filepath.Join(s.Dir, DigestSHA256([]byte(key))+".used")
	f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return false
	}
	if err := f.Close(); err != nil {
		return false
	}
	return true
}

func (s *DurableApprovalStore) Used(key string) bool {
	if key == "" {
		return true
	}
	_, err := os.Stat(filepath.Join(s.Dir, DigestSHA256([]byte(key))+".used"))
	return err == nil
}
