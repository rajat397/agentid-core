package agentid

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// This file is the hierarchical budget store of ideal-state P2 (P2-R05).
// A budget key is path-structured (org/team/agent/session); consuming a child
// budget reserves on EVERY ancestor key in one transaction, so total
// consumption under any subtree can never exceed the ancestor cap (AT3).
// A reservation token is single-use and bound to the envelope digest. Its
// state machine is reserved -> in_flight -> committed | released, plus
// unresolved: the move to in_flight is a durable write-ahead record made
// BEFORE the downstream call, and a reservation that may have caused an
// effect never returns to available. Only a `reserved` row that never went in
// flight is reclaimed by the TTL (P2.4).

// Reservation states (P2.4, extended for crash safety).
const (
	BudgetStateReserved   = "reserved"
	BudgetStateInFlight   = "in_flight"
	BudgetStateCommitted  = "committed"
	BudgetStateReleased   = "released"
	BudgetStateUnresolved = "unresolved"
)

// budgetSchemaVersion is the SQLite user_version of the reservation schema.
// Version 2 added the in_flight/unresolved states and the resolution columns.
// Version 3 added the active flag to budget_cap: a cap follows the current
// signed chain, and a retired cap keeps its row so its history survives.
// Version 4 added the action nonce: one nonce is one action, so a retry is
// idempotent instead of a second charge (P3-R05).
const budgetSchemaVersion = 4

const budgetReservationTableDDL = `CREATE TABLE IF NOT EXISTS budget_reservation (
  token TEXT PRIMARY KEY,
  budget_key TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK (amount > 0),
  envelope_digest TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('reserved','in_flight','committed','released','unresolved')),
  expires_at INTEGER NOT NULL,
  evidence TEXT NOT NULL DEFAULT '',
  resolved_by TEXT NOT NULL DEFAULT '',
  resolution_reason TEXT NOT NULL DEFAULT '',
  resolved_at INTEGER NOT NULL DEFAULT 0,
  nonce TEXT NOT NULL DEFAULT ''
)`

// budgetNonceIndex makes one nonce one live reservation. A released hold is
// excluded: it is no consumption, so a retry after a known failure may reserve
// again. A committed or in-flight hold stays in the index forever: the token is
// single use.
const budgetNonceIndex = `CREATE UNIQUE INDEX IF NOT EXISTS budget_reservation_nonce
  ON budget_reservation(nonce) WHERE nonce != '' AND state != 'released'`

// defaultBudgetTTL bounds how long a `reserved` hold lasts without a commit or
// an extension. The gate heartbeats (Extend) while a downstream call runs, so a
// successful call is charged even past the original TTL. Once a hold is
// in_flight the TTL never reclaims it: a crashed caller leaves a charged hold
// that is resolved from evidence or by an operator, never silently dropped.
const defaultBudgetTTL = 5 * time.Minute

// BudgetCap is one cap: an amount in integer minor units of one unit (P2 §3).
type BudgetCap struct {
	Amount int64
	Unit   string
}

// BudgetRef is one hierarchical budget bound: a path-structured key and the
// cap that applies at it (P2 §3).
type BudgetRef struct {
	Key string
	Cap BudgetCap
}

// BudgetReservation is the single-use token Reserve returns. EnvelopeDigest is
// the envelope the token is bound to; Commit and Release require it again.
type BudgetReservation struct {
	Token          string
	BudgetKey      string
	Amount         int64
	EnvelopeDigest string
	ExpiresAt      time.Time
}

// BudgetError is a classified budget failure in the P2.5 taxonomy: AT-E004
// when a reservation loses the race or would exceed a cap, AT-E005 when the
// request is malformed or cannot be compared.
type BudgetError struct {
	Code   string
	Detail string
}

func (e *BudgetError) Error() string { return e.Code + ": " + e.Detail }

// BudgetStore is the durable reservation ledger. Caps are registered per key;
// reservations are counted against every ancestor key of their path.
type BudgetStore struct {
	db *sql.DB
	// Dir is the directory holding budgets.db (empty for an in-memory store).
	Dir string
	// TTL bounds a reservation's hold; zero means defaultBudgetTTL.
	TTL time.Duration
	// now is the clock (tests replace it); nil means time.Now.
	now func() time.Time
}

// OpenBudgetStore opens (creating if needed) the durable budget store under
// dir. WAL and full synchronous are attempted, as the receipt ledger does.
func OpenBudgetStore(dir string) (*BudgetStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("budget store: a directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "budgets.db"))
	if err != nil {
		return nil, err
	}
	if err := migrateBudgetStore(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
CREATE TABLE IF NOT EXISTS budget_cap (
  key TEXT PRIMARY KEY,
  amount INTEGER NOT NULL CHECK (amount >= 0),
  unit TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1
);
` + budgetReservationTableDDL + `;
CREATE TABLE IF NOT EXISTS budget_reservation_key (
  token TEXT NOT NULL,
  key TEXT NOT NULL,
  PRIMARY KEY (token, key)
);
CREATE INDEX IF NOT EXISTS budget_reservation_key_key ON budget_reservation_key(key);
CREATE INDEX IF NOT EXISTS budget_reservation_state ON budget_reservation(state, expires_at);
` + budgetNonceIndex); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &BudgetStore{db: db, Dir: dir, TTL: defaultBudgetTTL, now: time.Now}, nil
}

// migrateBudgetStore upgrades a store written by an earlier schema. The
// reservation and cap rows are durable budget consumption and authority, so
// they are copied or altered in place, never dropped: discarding them would
// reset every cap.
func migrateBudgetStore(db *sql.DB) error {
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version >= budgetSchemaVersion {
		return nil
	}
	if version < 2 {
		if err := migrateBudgetReservationsV2(db); err != nil {
			return err
		}
	}
	if version < 3 {
		if err := migrateBudgetCapsV3(db); err != nil {
			return err
		}
	}
	if version < 4 {
		if err := migrateBudgetNonceV4(db); err != nil {
			return err
		}
	}
	_, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, budgetSchemaVersion))
	return err
}

// migrateBudgetReservationsV2 adds the in_flight/unresolved states and the
// resolution columns to a pre-P2-F store.
func migrateBudgetReservationsV2(db *sql.DB) error {
	var existing string
	err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='budget_reservation'`).Scan(&existing)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, statement := range []string{
		`ALTER TABLE budget_reservation RENAME TO budget_reservation_v1`,
		budgetReservationTableDDL,
		`INSERT INTO budget_reservation (token, budget_key, amount, envelope_digest, state, expires_at)
   SELECT token, budget_key, amount, envelope_digest, state, expires_at FROM budget_reservation_v1`,
		`DROP TABLE budget_reservation_v1`,
	} {
		if _, err := tx.Exec(statement); err != nil {
			return fmt.Errorf("budget store migration: %w", err)
		}
	}
	return tx.Commit()
}

// migrateBudgetCapsV3 adds the active flag to budget_cap. Existing caps become
// active (their chain is what registered them); the next chain registration
// retires whatever the current chain no longer carries.
func migrateBudgetCapsV3(db *sql.DB) error {
	var existing string
	err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='budget_cap'`).Scan(&existing)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	var active int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('budget_cap') WHERE name = 'active'`).Scan(&active); err != nil {
		return err
	}
	if active > 0 {
		return nil
	}
	_, err = db.Exec(`ALTER TABLE budget_cap ADD COLUMN active INTEGER NOT NULL DEFAULT 1`)
	return err
}

// migrateBudgetNonceV4 adds the action nonce and its uniqueness index. The
// nonce is empty on every existing row (a reservation made without an action
// nonce is never idempotent), so the migration changes no consumption.
func migrateBudgetNonceV4(db *sql.DB) error {
	var existing string
	err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='budget_reservation'`).Scan(&existing)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	var column int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('budget_reservation') WHERE name = 'nonce'`).Scan(&column); err != nil {
		return err
	}
	if column == 0 {
		if _, err := db.Exec(`ALTER TABLE budget_reservation ADD COLUMN nonce TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err = db.Exec(budgetNonceIndex)
	return err
}

// Close releases the database handle.
func (s *BudgetStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *BudgetStore) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *BudgetStore) ttl() time.Duration {
	if s.TTL <= 0 {
		return defaultBudgetTTL
	}
	return s.TTL
}

// reservationExpiry is the unix-second expiry for a reservation taken at now.
// The TTL rounds up to whole seconds: expires_at has second resolution, and a
// sub-second TTL truncated to zero would expire instantly.
func reservationExpiry(now time.Time, ttl time.Duration) int64 {
	seconds := int64((ttl + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return now.Unix() + seconds
}

// withTx runs fn inside one BEGIN IMMEDIATE transaction on one connection, so
// the cap check and the reservation insert are serialized against every other
// writer (in this process and others sharing the file). Busy is retried with a
// bounded wait, as the receipt ledger does.
func (s *BudgetStore) withTx(fn func(*sql.Conn) error) error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout=5000`); err != nil {
		return err
	}
	var beginErr error
	for attempt := 0; attempt < 200; attempt++ {
		if _, beginErr = conn.ExecContext(ctx, `BEGIN IMMEDIATE`); beginErr == nil {
			break
		}
		if !strings.Contains(beginErr.Error(), "SQLITE_BUSY") &&
			!strings.Contains(beginErr.Error(), "database is locked") {
			return beginErr
		}
		time.Sleep(10 * time.Millisecond)
	}
	if beginErr != nil {
		return beginErr
	}
	if err := fn(conn); err != nil {
		_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		return err
	}
	return nil
}

// budgetAncestorKeys validates a path-structured budget key and returns every
// ancestor prefix including the key itself, root first:
// org/team/agent/session -> org, org/team, org/team/agent, org/team/agent/session.
func budgetAncestorKeys(key string) ([]string, error) {
	if key == "" {
		return nil, errors.New("budget key is empty")
	}
	if strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return nil, fmt.Errorf("budget key %q must not start or end with %q", key, "/")
	}
	segments := strings.Split(key, "/")
	ancestors := make([]string, 0, len(segments))
	current := ""
	for _, segment := range segments {
		if segment == "" {
			return nil, fmt.Errorf("budget key %q has an empty path segment", key)
		}
		if segment == "." || segment == ".." {
			return nil, fmt.Errorf("budget key %q has a relative path segment %q", key, segment)
		}
		if current == "" {
			current = segment
		} else {
			current += "/" + segment
		}
		ancestors = append(ancestors, current)
	}
	return ancestors, nil
}

// budgetCapUpsert registers a cap at a key and marks it active. A cap is active
// while the current signed chain carries it; a retired cap keeps its row (and
// its reservation history) so restoring the key cannot launder past spend.
const budgetCapUpsert = `INSERT INTO budget_cap (key, amount, unit, active) VALUES (?,?,?,1)
ON CONFLICT(key) DO UPDATE SET amount=excluded.amount, unit=excluded.unit, active=1`

// SetCap registers (or replaces) the cap at one budget key and makes it active.
func (s *BudgetStore) SetCap(key string, cap BudgetCap) error {
	if _, err := budgetAncestorKeys(key); err != nil {
		return err
	}
	if cap.Amount < 0 {
		return fmt.Errorf("budget cap at %q must not be negative, got %d", key, cap.Amount)
	}
	if strings.TrimSpace(cap.Unit) == "" {
		return fmt.Errorf("budget cap at %q needs a unit", key)
	}
	_, err := s.db.Exec(budgetCapUpsert, key, cap.Amount, cap.Unit)
	return err
}

// budgetQueryer is the subset of *sql.DB and *sql.Conn the ledger reads use.
type budgetQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// consumedAt sums the active consumption attributed to one key: committed,
// unresolved and in-flight rows always count (an in-flight row may already
// have caused its effect, so age never returns it), and a reserved row counts
// until its TTL elapses. Released rows count nothing.
func consumedAt(q budgetQueryer, key string, now int64) (int64, error) {
	var used int64
	err := q.QueryRowContext(context.Background(), `SELECT COALESCE(SUM(r.amount), 0)
FROM budget_reservation r JOIN budget_reservation_key k ON k.token = r.token
WHERE k.key = ? AND (r.state IN ('committed','in_flight','unresolved')
  OR (r.state = 'reserved' AND r.expires_at > ?))`,
		key, now).Scan(&used)
	return used, err
}

// Reserve atomically checks and charges amount (integer minor units) on every
// ancestor key of budgetKey in one transaction. It fails with AT-E004 if any
// ancestor would exceed its cap, and changes nothing in that case. It carries
// no action nonce, so it is not idempotent: use ReserveAction on the action
// path.
func (s *BudgetStore) Reserve(budgetKey string, amount int64, envelopeDigest string) (*BudgetReservation, error) {
	return s.reserve(budgetKey, amount, envelopeDigest, "")
}

// ReserveAction is Reserve for one action: the action nonce makes the
// consumption idempotent (P3-R05). The same nonce reserved twice charges once:
// the second attempt returns the first hold while it is live, and is rejected
// as a replay once the nonce is spent (in flight, committed or unresolved) or
// bound to a different envelope digest. A released hold is no consumption, so
// a retry after a known failure reserves again. The nonce is required: an
// action that cannot be identified cannot be made idempotent.
func (s *BudgetStore) ReserveAction(budgetKey string, amount int64, envelopeDigest, nonce string) (*BudgetReservation, error) {
	if strings.TrimSpace(nonce) == "" {
		return nil, &BudgetError{Code: ChainErrIndeterminate,
			Detail: "an action nonce is required for an idempotent reservation"}
	}
	return s.reserve(budgetKey, amount, envelopeDigest, nonce)
}

func (s *BudgetStore) reserve(budgetKey string, amount int64, envelopeDigest, nonce string) (*BudgetReservation, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("budget: nil store")
	}
	if strings.TrimSpace(envelopeDigest) == "" {
		return nil, &BudgetError{Code: ChainErrIndeterminate,
			Detail: "a reservation must be bound to an envelope digest"}
	}
	if amount <= 0 {
		return nil, &BudgetError{Code: ChainErrIndeterminate,
			Detail: fmt.Sprintf("reservation amount must be positive minor units, got %d", amount)}
	}
	ancestors, err := budgetAncestorKeys(budgetKey)
	if err != nil {
		return nil, &BudgetError{Code: ChainErrIndeterminate, Detail: err.Error()}
	}
	now := s.clock()
	reservation := &BudgetReservation{
		Token: "brv_" + randomToken16(), BudgetKey: budgetKey, Amount: amount,
		EnvelopeDigest: envelopeDigest, ExpiresAt: now.Add(s.ttl()),
	}
	expiresAt := reservationExpiry(now, s.ttl())
	var idempotent *BudgetReservation
	err = s.withTx(func(conn *sql.Conn) error {
		if nonce != "" {
			var existing BudgetReservation
			var state string
			var expires int64
			err := conn.QueryRowContext(context.Background(),
				`SELECT token, budget_key, amount, envelope_digest, state, expires_at
FROM budget_reservation WHERE nonce = ? AND state != 'released'`, nonce).Scan(
				&existing.Token, &existing.BudgetKey, &existing.Amount, &existing.EnvelopeDigest,
				&state, &expires)
			switch {
			case err == nil:
				if existing.EnvelopeDigest != envelopeDigest {
					return &BudgetError{Code: ChainErrIndeterminate, Detail: fmt.Sprintf(
						"action nonce %q is already bound to envelope digest %s, not %s",
						nonce, existing.EnvelopeDigest, envelopeDigest)}
				}
				if state == BudgetStateReserved && expires <= now.Unix() {
					// The TTL returns a never-in-flight hold to available
					// (the same rule Commit applies): the retry may reserve.
					if _, err := conn.ExecContext(context.Background(),
						`UPDATE budget_reservation SET state='released' WHERE token = ?`, existing.Token); err != nil {
						return err
					}
				} else if state == BudgetStateReserved {
					existing.ExpiresAt = time.Unix(expires, 0).UTC()
					idempotent = &existing
					return nil
				} else {
					return &BudgetError{Code: ChainErrIndeterminate, Detail: fmt.Sprintf(
						"action nonce %q is already %s: a reservation is single use", nonce, state)}
				}
			case err != sql.ErrNoRows:
				return err
			}
		}
		capped := 0
		for _, ancestor := range ancestors {
			var capAmount int64
			var unit string
			err := conn.QueryRowContext(context.Background(),
				`SELECT amount, unit FROM budget_cap WHERE key = ? AND active = 1`, ancestor).Scan(&capAmount, &unit)
			if err == sql.ErrNoRows {
				continue
			}
			if err != nil {
				return err
			}
			capped++
			used, err := consumedAt(conn, ancestor, now.Unix())
			if err != nil {
				return err
			}
			// No overflow: used >= 0 and capAmount >= 0, so the difference
			// is bounded by capAmount.
			if capAmount-used < amount {
				return &BudgetError{Code: ChainErrBudget, Detail: fmt.Sprintf(
					"budget %q would exceed its cap: %d used + %d requested > %d",
					ancestor, used, amount, capAmount)}
			}
		}
		if capped == 0 {
			return &BudgetError{Code: ChainErrBudget, Detail: fmt.Sprintf(
				"no cap covers budget key %q; refusing an unbounded reservation", budgetKey)}
		}
		if _, err := conn.ExecContext(context.Background(), `INSERT INTO budget_reservation
(token, budget_key, amount, envelope_digest, state, expires_at, nonce) VALUES (?,?,?,?,'reserved',?,?)`,
			reservation.Token, budgetKey, amount, envelopeDigest, expiresAt, nonce); err != nil {
			return err
		}
		for _, ancestor := range ancestors {
			if _, err := conn.ExecContext(context.Background(),
				`INSERT INTO budget_reservation_key (token, key) VALUES (?,?)`,
				reservation.Token, ancestor); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if idempotent != nil {
		return idempotent, nil
	}
	return reservation, nil
}

// Commit turns a hold into a consumption. It refuses a token that is already
// settled (single use), a different envelope digest, and an elapsed `reserved`
// TTL (which returns the reservation to available, never silently commits it).
// An `in_flight` hold commits however late: its effect may already have
// happened, so the TTL never applied to it.
func (s *BudgetStore) Commit(token, envelopeDigest string) error {
	return s.transition(token, envelopeDigest, BudgetStateCommitted)
}

// Release returns a hold to available after a known failure. Same guards as
// Commit, except that an in-flight hold is released on the caller's explicit
// outcome, not on the TTL.
func (s *BudgetStore) Release(token, envelopeDigest string) error {
	return s.transition(token, envelopeDigest, BudgetStateReleased)
}

// transition settles a hold. From `reserved` the TTL still applies (an elapsed
// hold returns to available). From `in_flight` it never does: the effect may
// already have happened, so only an explicit commit or release settles it,
// however late.
func (s *BudgetStore) transition(token, envelopeDigest, next string) error {
	if s == nil || s.db == nil {
		return errors.New("budget: nil store")
	}
	if token == "" {
		return errors.New("budget: empty reservation token")
	}
	if strings.TrimSpace(envelopeDigest) == "" {
		return errors.New("budget: an envelope digest is required to settle a reservation")
	}
	var logical error
	err := s.withTx(func(conn *sql.Conn) error {
		var bound, state string
		var expires int64
		err := conn.QueryRowContext(context.Background(),
			`SELECT envelope_digest, state, expires_at FROM budget_reservation WHERE token = ?`,
			token).Scan(&bound, &state, &expires)
		if err == sql.ErrNoRows {
			return fmt.Errorf("budget: unknown reservation token %q", token)
		}
		if err != nil {
			return err
		}
		if bound != envelopeDigest {
			return fmt.Errorf("budget: reservation %s is bound to envelope digest %s, not %s",
				token, bound, envelopeDigest)
		}
		switch state {
		case BudgetStateReserved:
			if expires <= s.clock().Unix() {
				if _, err := conn.ExecContext(context.Background(),
					`UPDATE budget_reservation SET state='released' WHERE token = ?`, token); err != nil {
					return err
				}
				logical = fmt.Errorf("budget: reservation %s expired at %s and returned to available",
					token, time.Unix(expires, 0).UTC().Format(timeLayout))
				return nil
			}
		case BudgetStateInFlight:
			// Never reclaimed by the TTL: the effect may already have happened.
		default:
			return fmt.Errorf("budget: reservation %s is already %s (single use)", token, state)
		}
		_, err = conn.ExecContext(context.Background(),
			`UPDATE budget_reservation SET state = ? WHERE token = ? AND state = ?`, next, token, state)
		return err
	})
	if err != nil {
		return err
	}
	return logical
}

// MarkInFlight durably records that the hold is about to reach its downstream
// effect (write-ahead). From then on the TTL never reclaims it: if the process
// dies before settling, the spend stays charged until it is resolved from
// evidence or by an operator. It refuses a settled token, a token bound to a
// different envelope digest, and an elapsed reserved token (which returns to
// available, so the call must not proceed unreserved).
func (s *BudgetStore) MarkInFlight(token, envelopeDigest string) error {
	if s == nil || s.db == nil {
		return errors.New("budget: nil store")
	}
	if token == "" {
		return errors.New("budget: empty reservation token")
	}
	if strings.TrimSpace(envelopeDigest) == "" {
		return errors.New("budget: an envelope digest is required to mark a reservation in flight")
	}
	return s.withTx(func(conn *sql.Conn) error {
		var bound, state string
		var expires int64
		err := conn.QueryRowContext(context.Background(),
			`SELECT envelope_digest, state, expires_at FROM budget_reservation WHERE token = ?`,
			token).Scan(&bound, &state, &expires)
		if err == sql.ErrNoRows {
			return fmt.Errorf("budget: unknown reservation token %q", token)
		}
		if err != nil {
			return err
		}
		if bound != envelopeDigest {
			return fmt.Errorf("budget: reservation %s is bound to envelope digest %s, not %s",
				token, bound, envelopeDigest)
		}
		if state != BudgetStateReserved {
			return fmt.Errorf("budget: reservation %s is %s, not reserved (single use)", token, state)
		}
		if expires <= s.clock().Unix() {
			if _, err := conn.ExecContext(context.Background(),
				`UPDATE budget_reservation SET state='released' WHERE token = ?`, token); err != nil {
				return err
			}
			return fmt.Errorf("budget: reservation %s expired at %s and returned to available",
				token, time.Unix(expires, 0).UTC().Format(timeLayout))
		}
		_, err = conn.ExecContext(context.Background(),
			`UPDATE budget_reservation SET state = 'in_flight' WHERE token = ? AND state = 'reserved'`, token)
		return err
	})
}

// Extend pushes a hold's expiry forward by the TTL. It is the heartbeat a caller
// runs while its downstream call is in flight, so a successful call that
// outlives the original TTL still commits its real spend instead of losing the
// hold. It refuses a settled token and a token bound to a different envelope
// digest; an elapsed `reserved` token returns to available, exactly as a commit
// would, and can never be resurrected, while an `in_flight` token is extended
// even past its window (it was never reclaimed).
func (s *BudgetStore) Extend(token, envelopeDigest string) error {
	if s == nil || s.db == nil {
		return errors.New("budget: nil store")
	}
	if token == "" {
		return errors.New("budget: empty reservation token")
	}
	if strings.TrimSpace(envelopeDigest) == "" {
		return errors.New("budget: an envelope digest is required to extend a reservation")
	}
	now := s.clock()
	expires := reservationExpiry(now, s.ttl())
	var logical error
	err := s.withTx(func(conn *sql.Conn) error {
		var bound, state string
		var current int64
		err := conn.QueryRowContext(context.Background(),
			`SELECT envelope_digest, state, expires_at FROM budget_reservation WHERE token = ?`,
			token).Scan(&bound, &state, &current)
		if err == sql.ErrNoRows {
			return fmt.Errorf("budget: unknown reservation token %q", token)
		}
		if err != nil {
			return err
		}
		if bound != envelopeDigest {
			return fmt.Errorf("budget: reservation %s is bound to envelope digest %s, not %s",
				token, bound, envelopeDigest)
		}
		switch state {
		case BudgetStateReserved:
			if current <= now.Unix() {
				if _, err := conn.ExecContext(context.Background(),
					`UPDATE budget_reservation SET state='released' WHERE token = ?`, token); err != nil {
					return err
				}
				logical = fmt.Errorf("budget: reservation %s expired at %s and returned to available",
					token, time.Unix(current, 0).UTC().Format(timeLayout))
				return nil
			}
		case BudgetStateInFlight:
			// Heartbeat: extend past the window, never reclaim.
		default:
			return fmt.Errorf("budget: reservation %s is already %s (single use)", token, state)
		}
		_, err = conn.ExecContext(context.Background(),
			`UPDATE budget_reservation SET expires_at = ? WHERE token = ? AND state = ?`,
			expires, token, state)
		return err
	})
	if err != nil {
		return err
	}
	return logical
}

// Available reports what is left at key (cap minus active subtree
// consumption). capped is false when the key has no active cap: a cap retired
// by a newer chain does not apply, though its consumption is still recorded.
func (s *BudgetStore) Available(key string) (remaining int64, capped bool, err error) {
	if s == nil || s.db == nil {
		return 0, false, errors.New("budget: nil store")
	}
	ancestors, err := budgetAncestorKeys(key)
	if err != nil {
		return 0, false, err
	}
	var capAmount int64
	err = s.db.QueryRow(`SELECT amount FROM budget_cap WHERE key = ? AND active = 1`, ancestors[len(ancestors)-1]).Scan(&capAmount)
	if err == sql.ErrNoRows {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var used int64
	used, err = consumedAt(s.db, key, s.clock().Unix())
	if err != nil {
		return 0, false, err
	}
	return capAmount - used, true, nil
}

// PathUnit returns the unit shared by every active cap on key's path (nearest
// first). capped is false when no active cap covers the path; a path mixing
// units is AT-E005.
func (s *BudgetStore) PathUnit(key string) (unit string, capped bool, err error) {
	if s == nil || s.db == nil {
		return "", false, errors.New("budget: nil store")
	}
	ancestors, err := budgetAncestorKeys(key)
	if err != nil {
		return "", false, err
	}
	for i := len(ancestors) - 1; i >= 0; i-- {
		var candidate string
		err := s.db.QueryRow(`SELECT unit FROM budget_cap WHERE key = ? AND active = 1`, ancestors[i]).Scan(&candidate)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return "", false, err
		}
		if unit == "" {
			unit = candidate
			continue
		}
		if unit != candidate {
			return "", false, &BudgetError{Code: ChainErrIndeterminate, Detail: fmt.Sprintf(
				"budget path %q mixes units %q and %q", key, unit, candidate)}
		}
	}
	return unit, unit != "", nil
}

// exactInt64 converts a decoded JSON integer (json.Number) or a Go integer to
// int64 without a float round trip. A string or float is a type confusion and
// is refused (P2-R10).
func exactInt64(value any) (int64, error) {
	switch v := value.(type) {
	case jsonNumber:
		return strconv.ParseInt(v.String(), 10, 64)
	case int:
		return int64(v), nil
	case int64:
		return v, nil
	default:
		return 0, fmt.Errorf("not an integer: %T", value)
	}
}

// ReservationByEnvelope returns the latest reservation state for an envelope
// digest (recovery evidence for orphaned intents, P12-R04).
func (s *BudgetStore) ReservationByEnvelope(digest string) (string, bool) {
	if s == nil || s.db == nil || digest == "" {
		return "", false
	}
	var state string
	err := s.db.QueryRow(`SELECT state FROM budget_reservation WHERE envelope_digest = ? ORDER BY rowid DESC LIMIT 1`, digest).Scan(&state)
	if err != nil {
		return "", false
	}
	return state, true
}
