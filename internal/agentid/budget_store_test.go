package agentid

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// hasBudgetCode reports whether err is a classified budget failure with code.
func hasBudgetCode(err error, code string) bool {
	var budgetErr *BudgetError
	return errors.As(err, &budgetErr) && budgetErr.Code == code
}

func usd(amount int64) BudgetCap { return BudgetCap{Amount: amount, Unit: "USD"} }

func openTestBudgetStore(t *testing.T, caps ...BudgetRef) *BudgetStore {
	t.Helper()
	store, err := OpenBudgetStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for _, budget := range caps {
		if err := store.SetCap(budget.Key, budget.Cap); err != nil {
			t.Fatalf("set cap %s: %v", budget.Key, err)
		}
	}
	return store
}

func availableAt(t *testing.T, store *BudgetStore, key string) int64 {
	t.Helper()
	got, capped, err := store.Available(key)
	if err != nil {
		t.Fatalf("available %s: %v", key, err)
	}
	if !capped {
		t.Fatalf("available %s: key has no cap", key)
	}
	return got
}

// One reservation is charged against every ancestor key in the path, and a
// failed reservation changes nothing (no partially charged ancestor).
func TestBudgetReserveChargesEveryAncestorAtomically(t *testing.T) {
	store := openTestBudgetStore(t,
		BudgetRef{Key: "org", Cap: usd(1000)},
		BudgetRef{Key: "org/team", Cap: usd(1000)},
		BudgetRef{Key: "org/team/agent", Cap: usd(1000)})
	digest := DigestSHA256([]byte("envelope-1"))
	reservation, err := store.Reserve("org/team/agent/session", 400, digest)
	if err != nil {
		t.Fatal(err)
	}
	if reservation.Token == "" || reservation.Amount != 400 || reservation.EnvelopeDigest != digest {
		t.Fatalf("reservation = %+v", reservation)
	}
	for _, key := range []string{"org", "org/team", "org/team/agent"} {
		if got := availableAt(t, store, key); got != 600 {
			t.Fatalf("%s available = %d, want 600", key, got)
		}
	}

	// One ancestor cannot fund the request, so the whole reservation fails and
	// every ancestor keeps exactly what it had.
	if _, err := store.Reserve("org/team/agent/other", 700, DigestSHA256([]byte("envelope-2"))); err == nil {
		t.Fatal("reservation beyond the shared ancestor cap succeeded")
	} else if !hasBudgetCode(err, ChainErrBudget) {
		t.Fatalf("reservation error = %v, want %s", err, ChainErrBudget)
	}
	for _, key := range []string{"org", "org/team", "org/team/agent"} {
		if got := availableAt(t, store, key); got != 600 {
			t.Fatalf("%s available after a failed reservation = %d, want 600 (partial charge leaked)", key, got)
		}
	}

	if _, err := store.Reserve("org/team/agent/other", 600, DigestSHA256([]byte("envelope-3"))); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"org", "org/team", "org/team/agent"} {
		if got := availableAt(t, store, key); got != 0 {
			t.Fatalf("%s available = %d, want 0", key, got)
		}
	}
}

// A single exhausted ancestor blocks the reservation even when every other
// ancestor still has room.
func TestBudgetOneAncestorAtCapBlocksWholeReservation(t *testing.T) {
	store := openTestBudgetStore(t,
		BudgetRef{Key: "org", Cap: usd(1000)},
		BudgetRef{Key: "org/team", Cap: usd(100)},
		BudgetRef{Key: "org/team/agent", Cap: usd(1000)})
	if _, err := store.Reserve("org/team/agent/s1", 100, DigestSHA256([]byte("a"))); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reserve("org/team/agent/s2", 50, DigestSHA256([]byte("b"))); err == nil {
		t.Fatal("reservation succeeded although org/team is at its cap")
	} else if !hasBudgetCode(err, ChainErrBudget) {
		t.Fatalf("error = %v, want %s", err, ChainErrBudget)
	}
	if got := availableAt(t, store, "org"); got != 900 {
		t.Fatalf("org available = %d, want 900", got)
	}
	if got := availableAt(t, store, "org/team"); got != 0 {
		t.Fatalf("org/team available = %d, want 0", got)
	}
	if got := availableAt(t, store, "org/team/agent"); got != 900 {
		t.Fatalf("org/team/agent available = %d, want 900", got)
	}
}

// N parallel reserve+commit calls against one cap admit exactly floor(cap/amount)
// winners: no overspend and no deadlock.
func TestBudgetParallelReservationsNeverOverspend(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	const workers, amount = 24, 100
	var winners atomic.Int64
	failures := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			digest := DigestSHA256([]byte(fmt.Sprintf("parallel-%d", i)))
			reservation, err := store.Reserve("org/team/agent/session", amount, digest)
			if err != nil {
				// Losing the race is the expected outcome for most workers;
				// any other error is a real failure.
				if !hasBudgetCode(err, ChainErrBudget) {
					failures <- err
				}
				return
			}
			if err := store.Commit(reservation.Token, digest); err != nil {
				failures <- err
				return
			}
			winners.Add(1)
		}(i)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("parallel reservations deadlocked")
	}
	close(failures)
	for err := range failures {
		t.Fatalf("parallel reservation failed: %v", err)
	}
	if got := winners.Load(); got != 10 {
		t.Fatalf("winners = %d, want floor(1000/100) = 10", got)
	}
	if got := availableAt(t, store, "org"); got != 0 {
		t.Fatalf("org available = %d, want 0", got)
	}
}

// A reservation whose TTL elapses returns to available and can never commit.
func TestBudgetReservationTTLReturnsToAvailable(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org/team", Cap: usd(1000)})
	store.TTL = time.Minute
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	digest := DigestSHA256([]byte("ttl"))
	reservation, err := store.Reserve("org/team/agent", 400, digest)
	if err != nil {
		t.Fatal(err)
	}
	if got := availableAt(t, store, "org/team"); got != 600 {
		t.Fatalf("org/team available = %d, want 600", got)
	}
	now = now.Add(2 * time.Minute)
	if got := availableAt(t, store, "org/team"); got != 1000 {
		t.Fatalf("an elapsed reservation still holds budget: available = %d, want 1000", got)
	}
	if err := store.Commit(reservation.Token, digest); err == nil {
		t.Fatal("an elapsed reservation committed")
	}
	if _, err := store.Reserve("org/team/agent", 1000, DigestSHA256([]byte("ttl-2"))); err != nil {
		t.Fatalf("budget did not return to available: %v", err)
	}
}

// A heartbeat keeps a slow call's reservation alive: a successful call that
// outlives the original TTL is charged, not reclaimed.
func TestBudgetHeartbeatKeepsSlowCallCharged(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	store.TTL = time.Minute
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	digest := DigestSHA256([]byte("slow-call"))
	reservation, err := store.Reserve("org/team", 400, digest)
	if err != nil {
		t.Fatal(err)
	}
	// The heartbeat runs every TTL/3 while the downstream call is in flight.
	for beat := 0; beat < 5; beat++ {
		now = now.Add(30 * time.Second)
		if err := store.Extend(reservation.Token, digest); err != nil {
			t.Fatalf("heartbeat %d at %s: %v", beat, now.Format(timeLayout), err)
		}
	}
	// 150s past the original 60s TTL, the call succeeds and commits.
	if err := store.Commit(reservation.Token, digest); err != nil {
		t.Fatalf("a successful call past the TTL lost its spend: %v", err)
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("org available = %d, want 600 (the spend must be charged)", got)
	}
}

// The mutation control for the heartbeat: the identical timeline without an
// extension loses the hold to the TTL, so the commit fails (the old defect).
func TestBudgetSlowCallWithoutHeartbeatIsReclaimed(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	store.TTL = time.Minute
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	digest := DigestSHA256([]byte("slow-call-control"))
	reservation, err := store.Reserve("org/team", 400, digest)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(150 * time.Second)
	if err := store.Commit(reservation.Token, digest); err == nil {
		t.Fatal("an unextended reservation outlived its TTL and still committed")
	}
	if got := availableAt(t, store, "org"); got != 1000 {
		t.Fatalf("org available = %d, want 1000 (an abandoned hold is reclaimed)", got)
	}
}

// A late commit of an already-released row fails: the first late commit
// releases the elapsed row, the second reports it settled, and a new
// reservation can use the reclaimed budget.
func TestBudgetLateCommitOfReleasedReservationFails(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	store.TTL = time.Minute
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	digest := DigestSHA256([]byte("late"))
	reservation, err := store.Reserve("org/team", 400, digest)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := store.Reserve("org/team", 1000, DigestSHA256([]byte("reclaimer"))); err != nil {
		t.Fatalf("budget did not return to available after the TTL: %v", err)
	}
	if err := store.Commit(reservation.Token, digest); err == nil ||
		!strings.Contains(err.Error(), "expired") {
		t.Fatalf("late commit = %v, want an expired refusal", err)
	}
	if err := store.Commit(reservation.Token, digest); err == nil ||
		!strings.Contains(err.Error(), "already released") {
		t.Fatalf("second late commit = %v, want already released", err)
	}
	if err := store.Release(reservation.Token, digest); err == nil ||
		!strings.Contains(err.Error(), "already released") {
		t.Fatalf("late release = %v, want already released", err)
	}
}

// Extend refuses a settled row, an elapsed row (releasing it) and a token
// bound to a different envelope digest; a refusal changes no balance.
func TestBudgetExtendGuards(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	store.TTL = time.Minute
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	digest := DigestSHA256([]byte("extend"))
	reservation, err := store.Reserve("org/team", 400, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Extend(reservation.Token, DigestSHA256([]byte("other"))); err == nil {
		t.Fatal("extended a token bound to a different envelope digest")
	}
	if err := store.Commit(reservation.Token, digest); err != nil {
		t.Fatal(err)
	}
	if err := store.Extend(reservation.Token, digest); err == nil {
		t.Fatal("extended a committed token")
	}
	second, err := store.Reserve("org/team", 100, DigestSHA256([]byte("extend-2")))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if err := store.Extend(second.Token, second.EnvelopeDigest); err == nil ||
		!strings.Contains(err.Error(), "expired") {
		t.Fatalf("extend of an elapsed token = %v, want an expired refusal", err)
	}
	if err := store.Commit(second.Token, second.EnvelopeDigest); err == nil ||
		!strings.Contains(err.Error(), "already released") {
		t.Fatalf("commit after the failed extend = %v, want already released", err)
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("org available = %d, want 600 (only the committed 400 is charged)", got)
	}
}

// A token transitions once: a committed token cannot commit or release again,
// and a released token cannot commit.
func TestBudgetTokenIsSingleUse(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	digest := DigestSHA256([]byte("single-use"))
	reservation, err := store.Reserve("org/team", 300, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Commit(reservation.Token, digest); err != nil {
		t.Fatal(err)
	}
	if err := store.Commit(reservation.Token, digest); err == nil {
		t.Fatal("a token committed twice")
	}
	if err := store.Release(reservation.Token, digest); err == nil {
		t.Fatal("a committed token released")
	}
	if got := availableAt(t, store, "org"); got != 700 {
		t.Fatalf("org available = %d, want 700", got)
	}
	other, err := store.Reserve("org/team", 100, DigestSHA256([]byte("single-use-2")))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Release(other.Token, other.EnvelopeDigest); err != nil {
		t.Fatal(err)
	}
	if err := store.Release(other.Token, other.EnvelopeDigest); err == nil {
		t.Fatal("a token released twice")
	}
	if err := store.Commit(other.Token, other.EnvelopeDigest); err == nil {
		t.Fatal("a released token committed")
	}
	if got := availableAt(t, store, "org"); got != 700 {
		t.Fatalf("org available = %d, want 700", got)
	}
}

// A token is bound to the envelope digest it was reserved for: a different
// digest can neither commit nor release it, and the refusal changes nothing.
func TestBudgetTokenIsBoundToEnvelopeDigest(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	bound := DigestSHA256([]byte("envelope-a"))
	other := DigestSHA256([]byte("envelope-b"))
	reservation, err := store.Reserve("org", 100, bound)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Commit(reservation.Token, other); err == nil {
		t.Fatal("token committed for a different envelope digest")
	}
	if got := availableAt(t, store, "org"); got != 900 {
		t.Fatalf("a refused commit changed the balance: %d, want 900", got)
	}
	if err := store.Release(reservation.Token, other); err == nil {
		t.Fatal("token released for a different envelope digest")
	}
	if err := store.Commit(reservation.Token, bound); err != nil {
		t.Fatalf("token did not commit for its own digest: %v", err)
	}
}

// The canonical adversarial case: caps of $2,000 at the root and at every hop
// cannot spend $6,000 across three hops - exactly one $2,000 reservation wins.
func TestBudgetThreeHopChainCannotSpendSixThousand(t *testing.T) {
	const cap = int64(200000) // $2,000 in USD minor units
	store := openTestBudgetStore(t,
		BudgetRef{Key: "org", Cap: usd(cap)},
		BudgetRef{Key: "org/team", Cap: usd(cap)},
		BudgetRef{Key: "org/team/agent", Cap: usd(cap)})
	won := 0
	for hop := 1; hop <= 3; hop++ {
		_, err := store.Reserve("org/team/agent/session", cap, DigestSHA256([]byte(fmt.Sprintf("hop-%d", hop))))
		if err != nil {
			if !hasBudgetCode(err, ChainErrBudget) {
				t.Fatalf("hop %d: %v", hop, err)
			}
			continue
		}
		won++
	}
	if won != 1 {
		t.Fatalf("three $2,000 hops won %d reservations, want exactly 1 ($2,000 total, not $6,000)", won)
	}
	if got := availableAt(t, store, "org"); got != 0 {
		t.Fatalf("org available = %d, want 0", got)
	}
}

// A reservation with no cap anywhere on its path is refused: an uncapped
// reservation would guarantee nothing.
func TestBudgetReserveWithoutACapFailsClosed(t *testing.T) {
	store := openTestBudgetStore(t)
	if _, err := store.Reserve("org/team", 100, DigestSHA256([]byte("uncapped"))); err == nil {
		t.Fatal("uncapped reservation succeeded")
	} else if !hasBudgetCode(err, ChainErrBudget) {
		t.Fatalf("error = %v, want %s", err, ChainErrBudget)
	}
}

func TestBudgetKeyAndCapValidation(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(100)})
	digest := DigestSHA256([]byte("validation"))
	for _, key := range []string{"", "/org", "org/", "org//team", "org/./team", "org/../team"} {
		if _, err := store.Reserve(key, 1, digest); err == nil {
			t.Fatalf("reserve accepted invalid key %q", key)
		}
	}
	if _, err := store.Reserve("org", 0, digest); err == nil {
		t.Fatal("reserve accepted a zero amount")
	}
	if _, err := store.Reserve("org", 1, ""); err == nil {
		t.Fatal("reserve accepted an empty envelope digest")
	}
	if err := store.SetCap("bad//key", usd(1)); err == nil {
		t.Fatal("set cap accepted an invalid key")
	}
	if err := store.SetCap("k", BudgetCap{Amount: -1, Unit: "USD"}); err == nil {
		t.Fatal("set cap accepted a negative amount")
	}
	if err := store.SetCap("k", BudgetCap{Amount: 1}); err == nil {
		t.Fatal("set cap accepted an empty unit")
	}
}

// Reservations, caps and transitions are durable across a restart.
func TestBudgetStorePersistsAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenBudgetStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetCap("org", usd(1000)); err != nil {
		t.Fatal(err)
	}
	digest := DigestSHA256([]byte("durable"))
	reservation, err := store.Reserve("org/team", 300, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenBudgetStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got := availableAt(t, reopened, "org"); got != 700 {
		t.Fatalf("after reopen available = %d, want 700", got)
	}
	if err := reopened.Commit(reservation.Token, digest); err != nil {
		t.Fatalf("commit after reopen: %v", err)
	}
	if _, err := reopened.Reserve("org/team", 701, DigestSHA256([]byte("durable-2"))); err == nil {
		t.Fatal("a committed reservation was forgotten after reopen")
	}
	if _, err := reopened.Reserve("org/team", 700, DigestSHA256([]byte("durable-3"))); err != nil {
		t.Fatal(err)
	}
}
