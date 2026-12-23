package agentid

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// This file is the P2-F slice: a reservation that MAY have caused an effect
// never returns to available. The durable in_flight state is written ahead of
// the downstream call; only `reserved` rows that never went in flight are
// reclaimed by the TTL. An abandoned in_flight row is resolved from receipt
// evidence, or stays charged as `unresolved` until an operator resolves it
// with a recorded evidence reference.

// budgetTestNow is a fixed clock shared by the tests below.
var budgetTestNow = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

// mustReservationStatus reads one row and fails the test when it is missing.
func mustReservationStatus(t *testing.T, store *BudgetStore, token string) BudgetReservationStatus {
	t.Helper()
	status, err := store.ReservationStatus(token)
	if err != nil {
		t.Fatalf("reservation status %s: %v", token, err)
	}
	if status == nil {
		t.Fatalf("reservation %s not found", token)
	}
	return *status
}

// inFlightReservation reserves and marks one hold in flight on a test store.
func inFlightReservation(t *testing.T, store *BudgetStore, key string, amount int64, digest string) *BudgetReservation {
	t.Helper()
	reservation, err := store.Reserve(key, amount, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MarkInFlight(reservation.Token, digest); err != nil {
		t.Fatalf("mark in flight: %v", err)
	}
	return reservation
}

// An in-flight hold is charged past its TTL: the TTL may reclaim only a
// reservation that never went in flight.
func TestBudgetInFlightIsNeverReclaimedByTTL(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	store.TTL = time.Minute
	now := budgetTestNow
	store.now = func() time.Time { return now }
	digest := DigestSHA256([]byte("crash-after-effect"))
	reservation := inFlightReservation(t, store, "org/team", 400, digest)
	if got := mustReservationStatus(t, store, reservation.Token).State; got != BudgetStateInFlight {
		t.Fatalf("state = %q, want %q", got, BudgetStateInFlight)
	}

	now = now.Add(2 * time.Minute)
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("an in-flight hold returned to available after its TTL: available = %d, want 600", got)
	}
	// The hold is still counted: a second reservation can only use what is left.
	if _, err := store.Reserve("org/team", 601, DigestSHA256([]byte("second"))); err == nil {
		t.Fatal("the in-flight hold was reusable")
	}
	if err := store.Commit(reservation.Token, digest); err != nil {
		t.Fatalf("late commit of an in-flight hold: %v", err)
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("org available = %d, want 600 (the spend must stay charged)", got)
	}
}

// The crash-after-effect case: the process dies after the effect and before
// the commit, the TTL elapses, and the store reopens. The spend must still be
// charged, and with no receipt evidence the row stays charged as unresolved.
func TestBudgetCrashAfterEffectStaysChargedAfterReopen(t *testing.T) {
	dir := t.TempDir()
	now := budgetTestNow
	open := func() *BudgetStore {
		t.Helper()
		store, err := OpenBudgetStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		store.TTL = time.Minute
		store.now = func() time.Time { return now }
		return store
	}
	store := open()
	if err := store.SetCap("org", usd(1000)); err != nil {
		t.Fatal(err)
	}
	digest := DigestSHA256([]byte("crash-after-effect-reopen"))
	reservation := inFlightReservation(t, store, "org/team", 400, digest)
	if err := store.Close(); err != nil { // the process dies: no commit, no release
		t.Fatal(err)
	}

	now = now.Add(2 * time.Minute)
	reopened := open()
	defer reopened.Close()
	if got := availableAt(t, reopened, "org"); got != 600 {
		t.Fatalf("after reopen available = %d, want 600: a possible spend returned to available", got)
	}
	report, err := reopened.ReconcileFromEvidence(nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Unresolved != 1 || report.Committed != 0 || report.Released != 0 {
		t.Fatalf("reconcile report = %+v, want one unresolved", report)
	}
	if status := mustReservationStatus(t, reopened, reservation.Token); status.State != BudgetStateUnresolved {
		t.Fatalf("state = %q, want %q", status.State, BudgetStateUnresolved)
	}
	if got := availableAt(t, reopened, "org"); got != 600 {
		t.Fatalf("an unresolved hold returned to available: available = %d, want 600", got)
	}
	if count, err := reopened.UnresolvedCount(); err != nil || count != 1 {
		t.Fatalf("unresolved count = %d, %v; want 1", count, err)
	}
}

// Receipt evidence decides an abandoned in-flight row: a succeeded result
// commits it, a failed or not-executed result releases it, and no evidence
// leaves it charged as unresolved.
func TestBudgetReconcileFromEvidenceResolvesInFlight(t *testing.T) {
	cases := []struct {
		name        string
		outcome     string
		reference   string
		ok          bool
		wantState   string
		wantCharged int64
	}{
		{"success receipt", BudgetEvidenceSucceeded, "rcp_ok", true, BudgetStateCommitted, 600},
		{"failure receipt", BudgetEvidenceFailed, "rcp_failed", true, BudgetStateReleased, 1000},
		{"not executed receipt", BudgetEvidenceNotExecuted, "rcp_skipped", true, BudgetStateReleased, 1000},
		{"no receipt", "", "", false, BudgetStateUnresolved, 600},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
			store.TTL = time.Minute
			now := budgetTestNow
			store.now = func() time.Time { return now }
			digest := DigestSHA256([]byte("evidence-" + tc.name))
			reservation := inFlightReservation(t, store, "org/team", 400, digest)
			now = now.Add(2 * time.Minute)
			report, err := store.ReconcileFromEvidence(func(envelopeDigest string) (string, string, bool) {
				if envelopeDigest != digest {
					t.Fatalf("evidence asked for digest %q, want %q", envelopeDigest, digest)
				}
				return tc.outcome, tc.reference, tc.ok
			})
			if err != nil {
				t.Fatal(err)
			}
			status := mustReservationStatus(t, store, reservation.Token)
			if status.State != tc.wantState {
				t.Fatalf("state = %q, want %q", status.State, tc.wantState)
			}
			if tc.ok && status.Evidence != tc.reference {
				t.Fatalf("evidence = %q, want %q", status.Evidence, tc.reference)
			}
			if got := availableAt(t, store, "org"); got != tc.wantCharged {
				t.Fatalf("available = %d, want %d", got, tc.wantCharged)
			}
			if got := report.Committed + report.Released + report.Unresolved; got != 1 {
				t.Fatalf("report = %+v, want exactly one row accounted", report)
			}
		})
	}
}

// Operator resolution requires an evidence reference and records who/why; a
// second resolution fails, and a released row can never be committed.
func TestBudgetOperatorReconcileNeedsEvidenceAndRecordsWho(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	digest := DigestSHA256([]byte("operator"))
	reservation := inFlightReservation(t, store, "org/team", 400, digest)

	if err := store.ResolveReservation(BudgetResolution{
		Token: reservation.Token, Outcome: BudgetStateCommitted, Operator: "ops@example.com", Reason: "matched invoice",
	}); err == nil || !strings.Contains(err.Error(), "evidence") {
		t.Fatalf("resolution without evidence = %v, want an evidence refusal", err)
	}
	if status := mustReservationStatus(t, store, reservation.Token); status.State != BudgetStateInFlight {
		t.Fatalf("a refused resolution changed the row to %q", status.State)
	}
	if err := store.ResolveReservation(BudgetResolution{
		Token: reservation.Token, Outcome: "maybe", Evidence: "invoice INV-7", Operator: "ops@example.com",
	}); err == nil {
		t.Fatal("an unknown outcome was accepted")
	}
	if err := store.ResolveReservation(BudgetResolution{
		Token: reservation.Token, Outcome: BudgetStateCommitted, Evidence: "invoice INV-7",
		Operator: "ops@example.com", Reason: "downstream confirmed the order",
	}); err != nil {
		t.Fatalf("operator resolution: %v", err)
	}
	status := mustReservationStatus(t, store, reservation.Token)
	if status.State != BudgetStateCommitted || status.Evidence != "invoice INV-7" ||
		status.ResolvedBy != "ops@example.com" || status.ResolutionReason != "downstream confirmed the order" ||
		status.ResolvedAt.IsZero() {
		t.Fatalf("recorded resolution = %+v", status)
	}
	if err := store.ResolveReservation(BudgetResolution{
		Token: reservation.Token, Outcome: BudgetStateReleased, Evidence: "invoice INV-7", Operator: "ops@example.com",
	}); err == nil {
		t.Fatal("a resolved row was resolved twice")
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("available = %d, want 600", got)
	}

	released, err := store.Reserve("org/team", 100, DigestSHA256([]byte("released")))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Release(released.Token, released.EnvelopeDigest); err != nil {
		t.Fatal(err)
	}
	if err := store.ResolveReservation(BudgetResolution{
		Token: released.Token, Outcome: BudgetStateCommitted, Evidence: "invoice INV-8", Operator: "ops@example.com",
	}); err == nil {
		t.Fatal("a released row was committed")
	}
}

// The status listing reports every row with its state and recorded resolution.
func TestBudgetStatusListsReservations(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	now := budgetTestNow
	store.now = func() time.Time { return now }
	store.TTL = time.Minute
	held := inFlightReservation(t, store, "org/team", 100, DigestSHA256([]byte("listed")))
	other, err := store.Reserve("org/team", 200, DigestSHA256([]byte("other")))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := store.ReservationStatuses()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2: %+v", len(rows), rows)
	}
	states := map[string]string{}
	for _, row := range rows {
		states[row.Token] = row.State
	}
	if states[held.Token] != BudgetStateInFlight || states[other.Token] != BudgetStateReserved {
		t.Fatalf("states = %v", states)
	}
}

// A store written by the pre-in_flight schema keeps its rows and caps and
// accepts the new states after migration.
func TestBudgetStoreMigratesPreInFlightSchema(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "budgets.db"))
	if err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour).Unix()
	if _, err := db.Exec(`CREATE TABLE budget_cap (
  key TEXT PRIMARY KEY,
  amount INTEGER NOT NULL CHECK (amount >= 0),
  unit TEXT NOT NULL
);
CREATE TABLE budget_reservation (
  token TEXT PRIMARY KEY,
  budget_key TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK (amount > 0),
  envelope_digest TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('reserved','committed','released')),
  expires_at INTEGER NOT NULL
);
CREATE TABLE budget_reservation_key (
  token TEXT NOT NULL,
  key TEXT NOT NULL,
  PRIMARY KEY (token, key)
);
CREATE INDEX budget_reservation_key_key ON budget_reservation_key(key);
CREATE INDEX budget_reservation_state ON budget_reservation(state, expires_at);`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO budget_cap (key, amount, unit) VALUES ('org', 1000, 'USD');
INSERT INTO budget_reservation (token, budget_key, amount, envelope_digest, state, expires_at) VALUES ('brv_old', 'org/team', 400, 'digest-old', 'reserved', ?);
INSERT INTO budget_reservation_key (token, key) VALUES ('brv_old', 'org'), ('brv_old', 'org/team');`, future); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenBudgetStore(dir)
	if err != nil {
		t.Fatalf("open after schema change: %v", err)
	}
	defer store.Close()
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("migrated row lost: available = %d, want 600", got)
	}
	if err := store.MarkInFlight("brv_old", "digest-old"); err != nil {
		t.Fatalf("new state refused after migration: %v", err)
	}
	if got := mustReservationStatus(t, store, "brv_old").State; got != BudgetStateInFlight {
		t.Fatalf("state = %q, want %q", got, BudgetStateInFlight)
	}
}

// Receipt evidence: a succeeded result wins over an earlier failure (a retry
// succeeded), a conclusive failure or not-executed releases, and an
// inconclusive pending receipt is no evidence.
func TestBudgetEvidenceFromReceiptLedger(t *testing.T) {
	ledger := &Ledger{Receipts: []*Receipt{
		{ID: "rcp_pending", Decision: map[string]any{"envelope_digest": "d1"}, Outcome: map[string]any{"status": "allowed_pending"}},
		{ID: "rcp_failed", Decision: map[string]any{"envelope_digest": "d2"}, Outcome: map[string]any{"status": "failed"}},
		{ID: "rcp_skipped", Decision: map[string]any{"envelope_digest": "d3"}, Outcome: map[string]any{"status": "not_executed"}},
		{ID: "rcp_ok", Decision: map[string]any{"envelope_digest": "d4"}, Outcome: map[string]any{"status": "succeeded"}},
		{ID: "rcp_retry_failed", Decision: map[string]any{"envelope_digest": "d5"}, Outcome: map[string]any{"status": "failed"}},
		{ID: "rcp_retry_ok", Decision: map[string]any{"envelope_digest": "d5"}, Outcome: map[string]any{"status": "succeeded"}},
		{ID: "rcp_other", Decision: map[string]any{"envelope_digest": "d6"}, Outcome: map[string]any{"status": "allowed_pending"}},
	}}
	evidence := budgetEvidenceFromLedger(ledger)
	for _, tc := range []struct {
		digest, wantOutcome, wantRef string
		wantOK                       bool
	}{
		{"d1", "", "", false},
		{"d2", BudgetEvidenceFailed, "rcp_failed", true},
		{"d3", BudgetEvidenceNotExecuted, "rcp_skipped", true},
		{"d4", BudgetEvidenceSucceeded, "rcp_ok", true},
		{"d5", BudgetEvidenceSucceeded, "rcp_retry_ok", true},
		{"d6", "", "", false},
		{"d7", "", "", false},
	} {
		outcome, ref, ok := evidence(tc.digest)
		if outcome != tc.wantOutcome || ref != tc.wantRef || ok != tc.wantOK {
			t.Fatalf("%s: evidence = (%q, %q, %v), want (%q, %q, %v)",
				tc.digest, outcome, ref, ok, tc.wantOutcome, tc.wantRef, tc.wantOK)
		}
	}
}

// The receipt sink on disk is the evidence source used when the store opens:
// a succeeded receipt commits the abandoned hold.
func TestBudgetReconcileFromSinkEvidence(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	sinkDir := t.TempDir()
	wrapper := sinkTestWrapper(t, downstream.URL, sinkDir)
	if resp := sinkCall(t, wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("call denied: %v", resp["error"])
	}
	digest := stringField(wrapper.Ledger().Receipts[0].Decision, "envelope_digest")
	if digest == "" {
		t.Fatal("receipt carries no envelope digest")
	}

	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	store.TTL = time.Minute
	now := budgetTestNow
	store.now = func() time.Time { return now }
	reservation := inFlightReservation(t, store, "org/team", 400, digest)
	now = now.Add(2 * time.Minute)

	report, err := reconcileBudgetFromSink(store, sinkDir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Committed != 1 || report.Released != 0 || report.Unresolved != 0 {
		t.Fatalf("report = %+v, want one committed", report)
	}
	if status := mustReservationStatus(t, store, reservation.Token); status.State != BudgetStateCommitted {
		t.Fatalf("state = %q, want %q", status.State, BudgetStateCommitted)
	}
	if got := availableAt(t, store, "org"); got != 600 {
		t.Fatalf("available = %d, want 600", got)
	}
}

// The gate transitions the hold to in_flight before it calls the downstream:
// the downstream observes the durable write-ahead state, not a bare reserved.
func TestMCPBudgetMarksInFlightBeforeDownstream(t *testing.T) {
	store := openTestBudgetStore(t)
	var mu sync.Mutex
	observed := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rows, err := store.ReservationStatuses()
		mu.Lock()
		if err != nil {
			observed = "error: " + err.Error()
		} else if len(rows) == 1 {
			observed = rows[0].State
		}
		mu.Unlock()
		_, _ = w.Write([]byte(`{"order_id":"inflight"}`))
	}))
	defer server.Close()
	wrapper := budgetWrapper(t, store, server.URL, [][]any{
		{budgetEntry("org/team/agent", 100000)},
		{budgetEntry("org/team/agent", 100000)},
	})
	response := callRPC(wrapper, 1, map[string]any{"amount": "500.00", "currency": "USD"})
	if AsMap(response["result"]) == nil {
		t.Fatalf("call denied: %+v", response)
	}
	mu.Lock()
	got := observed
	mu.Unlock()
	if got != BudgetStateInFlight {
		t.Fatalf("downstream ran while the hold was %q, want %q (write-ahead)", got, BudgetStateInFlight)
	}
	rows, err := store.ReservationStatuses()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].State != BudgetStateCommitted {
		t.Fatalf("rows after success = %+v, want one committed", rows)
	}
}

// Opening the gate reconciles an abandoned hold from receipts already in the
// ledger passed to the wrapper.
func TestMCPBudgetOpenReconcilesFromReceiptEvidence(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"order_id":"evidenced"}`))
	}))
	defer downstream.Close()
	store := openTestBudgetStore(t)
	store.TTL = time.Minute
	now := budgetTestNow
	store.now = func() time.Time { return now }
	wrapper := budgetWrapper(t, store, downstream.URL, [][]any{
		{budgetEntry("org/team/agent", 1000000)},
		{budgetEntry("org/team/agent", 1000000)},
	})
	response := callRPC(wrapper, 1, map[string]any{"amount": "2000.00", "currency": "USD"})
	if AsMap(response["result"]) == nil {
		t.Fatalf("call denied: %+v", response)
	}
	digest := ""
	for _, receipt := range wrapper.Ledger().Receipts {
		if d := stringField(receipt.Decision, "envelope_digest"); d != "" {
			digest = d
			break
		}
	}
	if digest == "" {
		t.Fatal("no receipt carries an envelope digest")
	}
	// A crashed attempt with the same envelope left an in-flight hold.
	held := inFlightReservation(t, store, "org/team/agent/session", 50000, digest)
	now = now.Add(2 * time.Minute)

	config := wrapper.config
	config.Ledger = wrapper.Ledger()
	reopened, err := NewMCPWrapper(config)
	if err != nil {
		t.Fatal(err)
	}
	if status := mustReservationStatus(t, reopened.config.BudgetStore, held.Token); status.State != BudgetStateCommitted {
		t.Fatalf("state = %q, want %q (resolved from the succeeded receipt)", status.State, BudgetStateCommitted)
	}
	if got := availableAt(t, store, "org/team/agent"); got != 1000000-200000-50000 {
		t.Fatalf("available = %d, want %d", got, 1000000-200000-50000)
	}
}

// The unresolved count is exposed on the metric surface, so a hold that no
// evidence could resolve is visible, not silent.
func TestBudgetUnresolvedMetricRendered(t *testing.T) {
	store := openTestBudgetStore(t, BudgetRef{Key: "org", Cap: usd(1000)})
	store.TTL = time.Minute
	now := budgetTestNow
	store.now = func() time.Time { return now }
	inFlightReservation(t, store, "org/team", 400, DigestSHA256([]byte("metric")))
	now = now.Add(2 * time.Minute)
	wrapper := budgetWrapper(t, store, "", [][]any{nil, nil})
	rendered := string(wrapper.metrics.Render())
	if !strings.Contains(rendered, "agentid_budget_unresolved 1") {
		t.Fatalf("metrics do not expose the unresolved hold:\n%s", rendered)
	}
}

// The CLI reads the store and resolves one row only with a recorded evidence
// reference; a second resolution of the same row fails.
func TestBudgetCLIStatusAndReconcile(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenBudgetStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetCap("org", usd(1000)); err != nil {
		t.Fatal(err)
	}
	reservation := inFlightReservation(t, store, "org/team", 400, DigestSHA256([]byte("cli")))
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := runCLI(t, "budget", "status", "--store", dir)
	if code != 0 {
		t.Fatalf("status exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, reservation.Token) || !strings.Contains(stdout, BudgetStateInFlight) {
		t.Fatalf("status output does not list the hold:\n%s", stdout)
	}

	_, stderr, code = runCLI(t, "budget", "reconcile", "--store", dir,
		"--token", reservation.Token, "--outcome", BudgetStateCommitted)
	if code == 0 || !strings.Contains(stderr, "evidence") {
		t.Fatalf("reconcile without evidence exit %d stderr %q", code, stderr)
	}
	stdout, stderr, code = runCLI(t, "budget", "reconcile", "--store", dir,
		"--token", reservation.Token, "--outcome", BudgetStateCommitted,
		"--evidence", "invoice INV-9", "--operator", "ops@example.com", "--reason", "order confirmed")
	if code != 0 {
		t.Fatalf("reconcile exit %d: %s", code, stderr)
	}
	stdout, _, code = runCLI(t, "budget", "status", "--store", dir)
	if code != 0 || !strings.Contains(stdout, BudgetStateCommitted) || !strings.Contains(stdout, "invoice INV-9") {
		t.Fatalf("status after reconcile exit %d:\n%s", code, stdout)
	}
	_, _, code = runCLI(t, "budget", "reconcile", "--store", dir,
		"--token", reservation.Token, "--outcome", BudgetStateReleased,
		"--evidence", "invoice INV-9", "--operator", "ops@example.com")
	if code == 0 {
		t.Fatal("a resolved row was resolved twice through the CLI")
	}
}
