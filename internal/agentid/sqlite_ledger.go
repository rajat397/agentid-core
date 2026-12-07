package agentid

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"time"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// S2-11 SQLiteLedger: durable append-only receipt store. SQLite WAL+FULL attempted,
// transaction + `busy_timeout` + UNIQUE id; append-only API (no update/delete); commit-before-ack; NOT exactly-once downstream;
// no atomic cross-system; verify VerifyChain. Smallest complete durable slice.
type SQLiteLedger struct {
	db *sql.DB
}

func OpenSQLiteLedger(dir string) (*SQLiteLedger, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "ledger.db"))
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS receipts (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, json TEXT NOT NULL, prev_hash TEXT NOT NULL); 
CREATE TRIGGER IF NOT EXISTS receipts_append_only_update BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT,'append-only'); END; 
CREATE TRIGGER IF NOT EXISTS receipts_append_only_delete BEFORE DELETE ON receipts BEGIN SELECT RAISE(ABORT,'append-only'); END`); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &SQLiteLedger{db: db}, nil
}

func (l *SQLiteLedger) Close() error { return l.db.Close() }

// AppendReceipt persists a receipt append-only; commit-before-ack; UNIQUE id; NOT exactly-once.
func (l *SQLiteLedger) AppendReceipt(r *Receipt) error {
	data, err := CanonicalJSON(r.ToMap())
	if err != nil {
		return err
	}
	// S2-11: `BEGIN IMMEDIATE` + `busy_timeout=5000`; acquires write lock upfront.
	if _, err := l.db.Exec(`PRAGMA busy_timeout=5000`); err != nil { return err }
	conn, err := l.db.Conn(context.Background())
	if err != nil { return err }
	defer conn.Close()
	var beginErr error
	for attempt := 0; attempt < 50; attempt++ {
		if _, beginErr = conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); beginErr == nil { break }
		if !strings.Contains(beginErr.Error(), "SQLITE_BUSY") && !strings.Contains(beginErr.Error(), "database is locked") { return beginErr }
		time.Sleep(10 * time.Millisecond)
	}
	if beginErr != nil { return beginErr }
	if _, err := conn.ExecContext(context.Background(), `INSERT INTO receipts (id, json, prev_hash) VALUES (?,?,?)`, r.ID, string(data), r.PrevHash); err != nil {
		_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		return err
	}
	if _, err := conn.ExecContext(context.Background(), `COMMIT`); err != nil { return err }
	return nil // ack only after durable commit
}

// Load reads append-only receipts ordered by seq for restart recovery.
func (l *SQLiteLedger) Load() ([]*Receipt, error) {
	rows, err := l.db.Query(`SELECT json FROM receipts ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Receipt{}
	for rows.Next() {
		var j string
		if err := rows.Scan(&j); err != nil {
			return nil, err
		}
		m, err := DecodeJSON([]byte(j))
		if err != nil {
			return nil, err
		}
		r := ReceiptFromMap(AsMap(m)); out = append(out, &r)
	}
	return out, rows.Err()
}

// RebuildLedger returns an in-memory Ledger for VerifyChain after restart.
func (l *SQLiteLedger) Rebuild(keys map[string]string) (*Ledger, error) {
	recs, err := l.Load()
	if err != nil {
		return nil, err
	}
	ledger := &Ledger{Receipts: recs, SignerKeys: keys}
	if probs := ledger.VerifyChain(keys); len(probs) != 0 {
		return nil, fmt.Errorf("chain verify failed after restart: %v", probs)
	}
	return ledger, nil
}
