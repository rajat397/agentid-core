package agentid

import (
	"errors"
	"time"
)

// ConsumptionStore is the unified key-consumption contract (P12 §P12.3):
// Reserve atomically claims a key at most once across all callers. Adapters
// shipped here are claim==consume stores: the returned token is the key
// itself and ttl is ignored (keys never expire); two-phase stores would
// need Commit/Release honoured by callers. Budget reservations keep their
// amount-aware API
// (BudgetStore.Reserve/ReserveAction) — this interface covers replay-key
// consumption (approval keys, nonces), where claim==consume.
type ConsumptionStore interface {
	// Reserve claims key; ok=false when already consumed (replay) .
	Reserve(key string, ttl time.Duration) (token string, ok bool, err error)
	// Commit finalizes a reservation. For key-consumption stores the
	// claim is already durable; Commit is idempotent.
	Commit(token string) error
	// Release abandons a reservation. Single-use key stores cannot
	// unburn a claim and return an error.
	Release(token string) error
}

var errConsumptionSingleUse = errors.New("consumption is single-use: release unsupported")

// LedgerConsumptionStore adapts Ledger.ConsumeApproval (in-memory plus
// optional durable O_EXCL markers) to ConsumptionStore.
type LedgerConsumptionStore struct{ Ledger *Ledger }

func (s LedgerConsumptionStore) Reserve(key string, _ time.Duration) (string, bool, error) {
	if s.Ledger == nil {
		return "", false, errors.New("consumption: nil ledger")
	}
	return key, s.Ledger.ConsumeApproval(key), nil
}

func (s LedgerConsumptionStore) Commit(string) error { return nil }

func (s LedgerConsumptionStore) Release(string) error { return errConsumptionSingleUse }

// DurableConsumptionStore adapts DurableApprovalStore.ConsumeKey.
type DurableConsumptionStore struct{ Store *DurableApprovalStore }

func (s DurableConsumptionStore) Reserve(key string, _ time.Duration) (string, bool, error) {
	if s.Store == nil {
		return "", false, errors.New("consumption: nil durable store")
	}
	return key, s.Store.ConsumeKey(key), nil
}

func (s DurableConsumptionStore) Commit(string) error { return nil }

func (s DurableConsumptionStore) Release(string) error { return errConsumptionSingleUse }

// consumeOnce routes a replay-key claim through the configured
// ConsumptionStore when present, else the ledger's built-in claim.
func consumeOnce(opts ValidationOptions, key string) bool {
	if opts.Consumption != nil {
		_, ok, err := opts.Consumption.Reserve(key, 0)
		return err == nil && ok
	}
	return opts.Ledger.ConsumeApproval(key)
}

// isDurableConsumption reports whether a ConsumptionStore is one of the
// durable adapters (used by the CN-E007 production gate).
func isDurableConsumption(store ConsumptionStore) bool {
	switch s := store.(type) {
	case LedgerConsumptionStore:
		return s.Ledger != nil && s.Ledger.ApprovalStoreDir != ""
	case *LedgerConsumptionStore:
		return s != nil && s.Ledger != nil && s.Ledger.ApprovalStoreDir != ""
	case DurableConsumptionStore:
		return s.Store != nil
	case *DurableConsumptionStore:
		return s != nil && s.Store != nil
	}
	return false
}
