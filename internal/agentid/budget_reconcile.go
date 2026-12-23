package agentid

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// This file reconciles holds that may have caused an effect (P2-R05). An
// abandoned in-flight reservation is decided from receipt evidence, or stays
// charged as unresolved until an operator resolves it with a recorded
// reference. Nothing here ever returns budget to available without evidence.

// Evidence outcomes a receipt can supply for a reservation.
const (
	BudgetEvidenceSucceeded   = "succeeded"
	BudgetEvidenceFailed      = "failed"
	BudgetEvidenceNotExecuted = "not_executed"
)

// BudgetEvidence looks up the result receipt for an envelope digest. ok is
// false when no conclusive receipt exists, and the hold must then stay
// charged. reference names the receipt the outcome came from.
type BudgetEvidence func(envelopeDigest string) (outcome, reference string, ok bool)

// BudgetReconcileReport counts what one reconciliation decided.
type BudgetReconcileReport struct {
	Committed  int
	Released   int
	Unresolved int
}

// BudgetReservationStatus is one reservation row for `agentid budget status`.
type BudgetReservationStatus struct {
	Token            string
	BudgetKey        string
	Amount           int64
	EnvelopeDigest   string
	State            string
	ExpiresAt        time.Time
	Evidence         string
	ResolvedBy       string
	ResolutionReason string
	ResolvedAt       time.Time
}

// BudgetResolution is one operator decision about an abandoned reservation.
// Every field is recorded on the row: a reservation is never changed silently.
type BudgetResolution struct {
	Token    string
	Outcome  string // committed | released
	Evidence string // required: the reference the operator relied on
	Operator string // required: who resolved it
	Reason   string
}

// ReconcileFromEvidence decides every abandoned in-flight reservation (its
// heartbeat stopped: the expiry has elapsed). A succeeded receipt commits it,
// a failed or not-executed receipt releases it, and no evidence leaves it
// charged as unresolved. Rows whose heartbeat is still current are never
// touched: they may belong to a live call.
func (s *BudgetStore) ReconcileFromEvidence(evidence BudgetEvidence) (BudgetReconcileReport, error) {
	var report BudgetReconcileReport
	if s == nil || s.db == nil {
		return report, errors.New("budget: nil store")
	}
	now := s.clock().Unix()
	err := s.withTx(func(conn *sql.Conn) error {
		rows, err := conn.QueryContext(context.Background(), `SELECT token, envelope_digest
FROM budget_reservation WHERE state = 'in_flight' AND expires_at <= ? ORDER BY token`, now)
		if err != nil {
			return err
		}
		type abandonedHold struct{ token, digest string }
		var abandoned []abandonedHold
		for rows.Next() {
			var row abandonedHold
			if err := rows.Scan(&row.token, &row.digest); err != nil {
				_ = rows.Close()
				return err
			}
			abandoned = append(abandoned, row)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, row := range abandoned {
			outcome, reference, ok := "", "", false
			if evidence != nil {
				outcome, reference, ok = evidence(row.digest)
			}
			next, reason := BudgetStateUnresolved, "no receipt evidence; kept charged"
			switch {
			case ok && outcome == BudgetEvidenceSucceeded:
				next, reason = BudgetStateCommitted, "reconciled from a succeeded receipt"
				report.Committed++
			case ok && (outcome == BudgetEvidenceFailed || outcome == BudgetEvidenceNotExecuted):
				next, reason = BudgetStateReleased, "reconciled from a "+outcome+" receipt"
				report.Released++
			default:
				report.Unresolved++
			}
			if _, err := conn.ExecContext(context.Background(), `UPDATE budget_reservation
SET state = ?, evidence = ?, resolved_by = 'auto:receipt-ledger', resolution_reason = ?, resolved_at = ?
WHERE token = ? AND state = 'in_flight'`,
				next, reference, reason, now, row.token); err != nil {
				return err
			}
		}
		return nil
	})
	return report, err
}

// ResolveReservation applies one operator decision to an in-flight or
// unresolved row. It requires an evidence reference and who decided, records
// both with the reason, and refuses a row that is already settled.
func (s *BudgetStore) ResolveReservation(resolution BudgetResolution) error {
	if s == nil || s.db == nil {
		return errors.New("budget: nil store")
	}
	outcome := strings.TrimSpace(resolution.Outcome)
	if outcome != BudgetStateCommitted && outcome != BudgetStateReleased {
		return fmt.Errorf("budget: resolution outcome must be %q or %q, got %q",
			BudgetStateCommitted, BudgetStateReleased, resolution.Outcome)
	}
	evidence := strings.TrimSpace(resolution.Evidence)
	if evidence == "" {
		return errors.New("budget: operator resolution requires an evidence reference")
	}
	operator := strings.TrimSpace(resolution.Operator)
	if operator == "" {
		return errors.New("budget: operator resolution requires who resolved it")
	}
	now := s.clock().Unix()
	return s.withTx(func(conn *sql.Conn) error {
		var state string
		err := conn.QueryRowContext(context.Background(),
			`SELECT state FROM budget_reservation WHERE token = ?`, resolution.Token).Scan(&state)
		if err == sql.ErrNoRows {
			return fmt.Errorf("budget: unknown reservation token %q", resolution.Token)
		}
		if err != nil {
			return err
		}
		if state != BudgetStateInFlight && state != BudgetStateUnresolved {
			return fmt.Errorf("budget: reservation %s is %s; only in_flight or unresolved rows can be resolved",
				resolution.Token, state)
		}
		_, err = conn.ExecContext(context.Background(), `UPDATE budget_reservation
SET state = ?, evidence = ?, resolved_by = ?, resolution_reason = ?, resolved_at = ?
WHERE token = ? AND state = ?`,
			outcome, evidence, operator, resolution.Reason, now, resolution.Token, state)
		return err
	})
}

const budgetReservationColumns = `token, budget_key, amount, envelope_digest, state, expires_at, evidence, resolved_by, resolution_reason, resolved_at`

// scanBudgetReservation reads one row of budgetReservationColumns.
func scanBudgetReservation(scan func(...any) error) (BudgetReservationStatus, error) {
	var row BudgetReservationStatus
	var expires, resolvedAt int64
	if err := scan(&row.Token, &row.BudgetKey, &row.Amount, &row.EnvelopeDigest, &row.State,
		&expires, &row.Evidence, &row.ResolvedBy, &row.ResolutionReason, &resolvedAt); err != nil {
		return row, err
	}
	row.ExpiresAt = time.Unix(expires, 0).UTC()
	if resolvedAt != 0 {
		row.ResolvedAt = time.Unix(resolvedAt, 0).UTC()
	}
	return row, nil
}

// ReservationStatus reads one reservation; nil means the token is unknown.
func (s *BudgetStore) ReservationStatus(token string) (*BudgetReservationStatus, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("budget: nil store")
	}
	row, err := scanBudgetReservation(s.db.QueryRow(
		`SELECT `+budgetReservationColumns+` FROM budget_reservation WHERE token = ?`, token).Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// ReservationStatuses lists every reservation, ordered by state and token.
func (s *BudgetStore) ReservationStatuses() ([]BudgetReservationStatus, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("budget: nil store")
	}
	rows, err := s.db.Query(`SELECT ` + budgetReservationColumns + ` FROM budget_reservation ORDER BY state, token`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BudgetReservationStatus
	for rows.Next() {
		row, err := scanBudgetReservation(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// UnresolvedCount is the number of holds kept charged without a decision,
// exposed as the agentid_budget_unresolved gauge.
func (s *BudgetStore) UnresolvedCount() (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("budget: nil store")
	}
	var count int64
	err := s.db.QueryRow(`SELECT COUNT(*) FROM budget_reservation WHERE state = 'unresolved'`).Scan(&count)
	return count, err
}

// budgetEvidenceFromLedger reads receipt evidence for an envelope digest. A
// succeeded result wins (a retry of the same envelope succeeded); otherwise a
// failed or not-executed result releases; an inconclusive receipt (blocked,
// allowed but no downstream result yet) is no evidence.
func budgetEvidenceFromLedger(ledger *Ledger) BudgetEvidence {
	return func(envelopeDigest string) (string, string, bool) {
		if ledger == nil || envelopeDigest == "" {
			return "", "", false
		}
		outcome, reference := "", ""
		for _, receipt := range ledger.Receipts {
			if receipt == nil || stringField(receipt.Decision, "envelope_digest") != envelopeDigest {
				continue
			}
			switch status := stringField(receipt.Outcome, "status"); status {
			case BudgetEvidenceSucceeded:
				return BudgetEvidenceSucceeded, receipt.ID, true
			case BudgetEvidenceFailed, BudgetEvidenceNotExecuted:
				if outcome == "" {
					outcome, reference = status, receipt.ID
				}
			}
		}
		return outcome, reference, outcome != ""
	}
}

// reconcileBudgetFromSink resolves abandoned in-flight holds from the durable
// receipt ledger when it is readable. A missing or unreadable ledger is no
// evidence, never a reason to return budget to available: those holds are
// reported unresolved and stay charged.
func reconcileBudgetFromSink(store *BudgetStore, sinkDir string) (BudgetReconcileReport, error) {
	if store == nil {
		return BudgetReconcileReport{}, nil
	}
	var evidence BudgetEvidence
	if sinkDir != "" {
		if ledger, err := LoadLedgerFromSinkDir(sinkDir); err == nil {
			evidence = budgetEvidenceFromLedger(ledger)
		}
	}
	return store.ReconcileFromEvidence(evidence)
}
