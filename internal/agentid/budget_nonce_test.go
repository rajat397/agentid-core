package agentid

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// This file is the P3-R05 slice: budget consumption is idempotent per action
// nonce. Reserve keeps no nonce (it is the raw primitive); ReserveAction is the
// action-level entry point the gate uses, and it carries the action nonce:
// the same nonce reserved twice charges once and the second attempt returns
// the first hold (or is rejected as a replay), never a second charge. A token
// stays single-use and bound to the envelope digest.

// mustReserveAction reserves one action hold and fails the test on error.
func mustReserveAction(t *testing.T, store *BudgetStore, key string, amount int64, digest, nonce string) *BudgetReservation {
	t.Helper()
	reservation, err := store.ReserveAction(key, amount, digest, nonce)
	if err != nil {
		t.Fatalf("reserve action %q: %v", nonce, err)
	}
	return reservation
}

// The same action nonce reserved twice charges once and returns the first
// hold; the token stays single-use.
func TestBudgetNonceReservedTwiceChargesOnce(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	digest := DigestSHA256([]byte("nonce-envelope"))
	first := mustReserveAction(t, store, "org/team", 400, digest, "nonce-1")
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("available after the first hold = %d, want 600", got)
	}
	second := mustReserveAction(t, store, "org/team", 400, digest, "nonce-1")
	if second.Token != first.Token {
		t.Fatalf("second hold token = %q, want the first outcome %q", second.Token, first.Token)
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("available after the second attempt = %d, want 600: the same nonce charged twice", got)
	}
	if err := store.Commit(first.Token, digest); err != nil {
		t.Fatal(err)
	}
	if err := store.Commit(second.Token, digest); err == nil {
		t.Fatal("the returned token committed twice (single use broken)")
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("available after commit = %d, want 600", got)
	}
}

// A nonce replayed against a different envelope digest is rejected, never
// charged, and the first hold keeps its binding.
func TestBudgetNonceReplayedAgainstDifferentEnvelopeRejected(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	first := mustReserveAction(t, store, "org/team", 400, DigestSHA256([]byte("envelope-a")), "nonce-replay")
	_, err := store.ReserveAction("org/team", 400, DigestSHA256([]byte("envelope-b")), "nonce-replay")
	if err == nil {
		t.Fatal("a nonce was reused for a different envelope")
	}
	if !hasBudgetCode(err, ChainErrIndeterminate) {
		t.Fatalf("replay error = %v, want %s", err, ChainErrIndeterminate)
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("a rejected replay changed the balance: %d, want 600", got)
	}
	if status := mustReservationStatus(t, store, first.Token); status.EnvelopeDigest != first.EnvelopeDigest {
		t.Fatalf("the first hold was rebound to %q", status.EnvelopeDigest)
	}
}

// Concurrent attempts with one nonce produce exactly one row and one charge:
// the transaction serializes them and every attempt sees the first hold.
func TestBudgetNonceConcurrentReservationsChargeOnce(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	digest := DigestSHA256([]byte("concurrent-nonce"))
	const workers = 16
	tokens := make(chan string, workers)
	failures := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reservation, err := store.ReserveAction("org/team", 400, digest, "nonce-shared")
			if err != nil {
				failures <- err
				return
			}
			tokens <- reservation.Token
		}()
	}
	wg.Wait()
	close(tokens)
	close(failures)
	for err := range failures {
		t.Fatalf("concurrent reserve: %v", err)
	}
	seen := map[string]bool{}
	for token := range tokens {
		seen[token] = true
	}
	if len(seen) != 1 {
		t.Fatalf("concurrent reserves returned %d distinct holds, want the one row", len(seen))
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("available = %d, want 600: concurrent attempts charged more than once", got)
	}
	rows, err := store.ReservationStatuses()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("reservation rows = %d, want 1", len(rows))
	}
}

// A released hold is no consumption: the same nonce may reserve again, and the
// retry is charged once when it commits.
func TestBudgetNonceRetryAfterReleaseIsANewHold(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	digest := DigestSHA256([]byte("retry-after-release"))
	first := mustReserveAction(t, store, "org/team", 400, digest, "nonce-retry")
	if err := store.Release(first.Token, digest); err != nil {
		t.Fatal(err)
	}
	second := mustReserveAction(t, store, "org/team", 400, digest, "nonce-retry")
	if second.Token == first.Token {
		t.Fatal("a released hold was handed out again instead of a new one")
	}
	if err := store.Commit(second.Token, digest); err != nil {
		t.Fatal(err)
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("available = %d, want 600 (one charge)", got)
	}
}

// Once a hold is committed (the effect may have happened) the nonce is spent:
// a retry is a replay, not a second charge.
func TestBudgetNonceAfterCommitIsRejected(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	digest := DigestSHA256([]byte("committed-nonce"))
	reservation := mustReserveAction(t, store, "org/team", 400, digest, "nonce-committed")
	if err := store.Commit(reservation.Token, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReserveAction("org/team", 400, digest, "nonce-committed"); err == nil {
		t.Fatal("a committed nonce was reserved again")
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("available = %d, want 600", got)
	}
}

// An in-flight hold may already have caused its effect: the nonce is spent.
func TestBudgetNonceAfterInFlightIsRejected(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	digest := DigestSHA256([]byte("in-flight-nonce"))
	reservation := mustReserveAction(t, store, "org/team", 400, digest, "nonce-in-flight")
	if err := store.MarkInFlight(reservation.Token, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReserveAction("org/team", 400, digest, "nonce-in-flight"); err == nil {
		t.Fatal("an in-flight nonce was reserved again")
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("available = %d, want 600", got)
	}
}

// An expired hold never went in flight, so the TTL returns it: the retry
// reserves a fresh hold instead of replaying the dead one.
func TestBudgetNonceExpiredHoldReturnsToAvailable(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	store.TTL = time.Minute
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	digest := DigestSHA256([]byte("expired-nonce"))
	first := mustReserveAction(t, store, "org/team", 400, digest, "nonce-expired")
	now = now.Add(2 * time.Minute)
	second := mustReserveAction(t, store, "org/team", 400, digest, "nonce-expired")
	if second.Token == first.Token {
		t.Fatal("an expired hold was replayed instead of returned to available")
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("available = %d, want 600", got)
	}
}

// An action reservation without a nonce is refused: idempotence is not
// optional on the action path.
func TestBudgetNonceIsRequiredForActionReservations(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	if _, err := store.ReserveAction("org/team", 400, DigestSHA256([]byte("no-nonce")), ""); err == nil {
		t.Fatal("an action reservation without a nonce succeeded")
	}
	if got := availableAt(t, store, "org"); got != 1000 {
		t.Fatalf("available = %d, want 1000", got)
	}
}

// A store written before the nonce column migrates in place: its rows and caps
// survive and action reservations work afterwards.
func TestBudgetStoreMigratesPreNonceSchema(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "budgets.db"))
	if err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour).Unix()
	if _, err := db.Exec(`CREATE TABLE budget_cap (
  key TEXT PRIMARY KEY,
  amount INTEGER NOT NULL CHECK (amount >= 0),
  unit TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE budget_reservation (
  token TEXT PRIMARY KEY,
  budget_key TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK (amount > 0),
  envelope_digest TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('reserved','in_flight','committed','released','unresolved')),
  expires_at INTEGER NOT NULL,
  evidence TEXT NOT NULL DEFAULT '',
  resolved_by TEXT NOT NULL DEFAULT '',
  resolution_reason TEXT NOT NULL DEFAULT '',
  resolved_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE budget_reservation_key (
  token TEXT NOT NULL,
  key TEXT NOT NULL,
  PRIMARY KEY (token, key)
);
CREATE INDEX budget_reservation_key_key ON budget_reservation_key(key);
CREATE INDEX budget_reservation_state ON budget_reservation(state, expires_at);
INSERT INTO budget_cap (key, amount, unit) VALUES ('org', 1000, 'USD');
INSERT INTO budget_reservation (token, budget_key, amount, envelope_digest, state, expires_at) VALUES ('brv_old', 'org/team', 400, 'digest-old', 'reserved', ?);
INSERT INTO budget_reservation_key (token, key) VALUES ('brv_old', 'org'), ('brv_old', 'org/team');
PRAGMA user_version = 3;`, future); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenBudgetStore(dir)
	if err != nil {
		t.Fatalf("open after the nonce schema change: %v", err)
	}
	defer store.Close()
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("migrated row lost: available = %d, want 600", got)
	}
	digest := DigestSHA256([]byte("post-migration"))
	reservation := mustReserveAction(t, store, "org/team", 100, digest, "nonce-migrated")
	if err := store.Commit(reservation.Token, digest); err != nil {
		t.Fatalf("commit after migration: %v", err)
	}
	if got := availableAt(t, store, "org"); got != 500 {
		t.Fatalf("available = %d, want 500", got)
	}
}

// The gate end to end: two identical calls share the generated action nonce,
// so the second is a replay - one downstream call, one charge, a denial
// receipt - never a second charge.
func TestMCPBudgetNonceReplayChargesOnce(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"order_id":"once"}`))
	}))
	defer server.Close()
	store := openTestBudgetStore(t)
	wrapper := budgetWrapper(t, store, server.URL, [][]any{
		{budgetEntry("org/team/agent", 100000)},
		{budgetEntry("org/team/agent", 100000)},
	})

	first := callRPC(wrapper, 1, map[string]any{"amount": 500, "currency": "USD"})
	if AsMap(first["result"]) == nil {
		t.Fatalf("first call denied: %+v", first)
	}
	second := callRPC(wrapper, 2, map[string]any{"amount": 500, "currency": "USD"})
	errObject := AsMap(second["error"])
	if errObject == nil {
		t.Fatalf("an identical action was charged twice: %+v", second)
	}
	if stringField(AsMap(errObject["data"]), "receipt_id") == "" {
		t.Fatal("the replay denial carries no receipt id")
	}
	if !strings.Contains(stringField(errObject, "message"), ChainErrIndeterminate) {
		t.Fatalf("replay denial = %q, want %s", stringField(errObject, "message"), ChainErrIndeterminate)
	}
	if calls.Load() != 1 {
		t.Fatalf("downstream calls = %d, want 1", calls.Load())
	}
	if got := availableAt(t, store, "org/team/agent"); got != 50000 {
		t.Fatalf("available = %d, want 50000 (one charge)", got)
	}
}
