package agentid

import (
	"database/sql"
	_ "modernc.org/sqlite"
	"os"
	"path/filepath"
	"sync"
)

// DurableApprovalStore persists single-use approval consumption atomically on a
// shared local filesystem. In-memory ApprovalWorkflow + this store = durable
// replay rejection for consumed approvals; not exactly-once downstream; no
// network/crash absolute; approval authenticity is separate (signed approvals).
type DurableApprovalStore struct {
	mu  sync.Mutex
	Dir string
}

func NewDurableApprovalStore(dir string) *DurableApprovalStore {
	return &DurableApprovalStore{Dir: dir}
}

// ConsumeKey atomically marks key used once across restart/process on local FS.
func (s *DurableApprovalStore) dbPath() string { return filepath.Join(s.Dir, "approvals.db") }

func (s *DurableApprovalStore) open() (*sql.DB, error) {
	if s.Dir == "" {
		return nil, os.ErrInvalid
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", s.dbPath())
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS used_approval (key TEXT PRIMARY KEY, created_at TEXT DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func (s *DurableApprovalStore) ConsumeKey(key string) bool {
	if key == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	db, err := s.open()
	if err != nil {
		return false
	}
	defer db.Close()
	// atomic single-statement insert; UNIQUE(key) => replay -> 0 rows; fail-closed on error.
	res, err := db.Exec(`INSERT OR IGNORE INTO used_approval (key) VALUES (?)`, DigestSHA256([]byte(key)))
	if err != nil {
		return false
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false
	}
	return n == 1
}

func (s *DurableApprovalStore) Used(key string) bool {
	if key == "" {
		return true
	}
	db, err := s.open()
	if err != nil {
		return false
	}
	defer db.Close()
	var one int
	err = db.QueryRow(`SELECT 1 FROM used_approval WHERE key=?`, DigestSHA256([]byte(key))).Scan(&one)
	return err == nil
}
