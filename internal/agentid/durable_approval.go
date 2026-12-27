package agentid

import (
	"database/sql"
	"encoding/json"
	"errors"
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

// SaveRequest persists one approval request (upsert by id).
func (s *DurableApprovalStore) SaveRequest(req *ApprovalRequest) error {
	if s == nil || req == nil || req.ID == "" {
		return os.ErrInvalid
	}
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	db, err := s.open()
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`INSERT OR REPLACE INTO approval_request (id, blob) VALUES (?, ?)`, req.ID, string(data))
	return err
}

// LoadRequest reads one persisted request by id.
func (s *DurableApprovalStore) LoadRequest(id string) (*ApprovalRequest, bool) {
	if s == nil || id == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	db, err := s.open()
	if err != nil {
		return nil, false
	}
	defer db.Close()
	var blob string
	if err := db.QueryRow(`SELECT blob FROM approval_request WHERE id=?`, id).Scan(&blob); err != nil {
		return nil, false
	}
	var req ApprovalRequest
	if err := json.Unmarshal([]byte(blob), &req); err != nil {
		return nil, false
	}
	return &req, true
}

// LoadAllRequests reads every persisted request.
func (s *DurableApprovalStore) LoadAllRequests() []ApprovalRequest {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	db, err := s.open()
	if err != nil {
		return nil
	}
	defer db.Close()
	rows, err := db.Query(`SELECT blob FROM approval_request`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []ApprovalRequest
	for rows.Next() {
		var blob string
		if err := rows.Scan(&blob); err != nil {
			continue
		}
		var req ApprovalRequest
		if err := json.Unmarshal([]byte(blob), &req); err == nil {
			out = append(out, req)
		}
	}
	return out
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
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS used_approval (key TEXT PRIMARY KEY, created_at TEXT DEFAULT CURRENT_TIMESTAMP); CREATE TABLE IF NOT EXISTS approval_request (id TEXT PRIMARY KEY, blob TEXT NOT NULL)`); err != nil {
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

// ConsumeApprovalAtomic marks every key used and stores the request
// snapshot in ONE transaction (R3 slice b / D-19): if any key was
// already used, nothing is written — the workflow approval is not
// burned by a replay-key failure. req must carry its final status.
func (s *DurableApprovalStore) ConsumeApprovalAtomic(req *ApprovalRequest, keys []string) error {
	if s == nil || req == nil || req.ID == "" {
		return os.ErrInvalid
	}
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	db, err := s.open()
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, key := range keys {
		if key == "" {
			continue
		}
		res, err := tx.Exec(`INSERT OR IGNORE INTO used_approval (key) VALUES (?)`, DigestSHA256([]byte(key)))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("approval replay: already used")
		}
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO approval_request (id, blob) VALUES (?, ?)`, req.ID, string(data)); err != nil {
		return err
	}
	return tx.Commit()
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
