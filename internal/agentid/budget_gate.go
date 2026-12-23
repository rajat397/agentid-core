package agentid

import (
	"fmt"
	"math/big"
	"sort"
	"sync"
	"time"
)

// This file wires the hierarchical budget store (budget_store.go) into the
// decision path: caps are registered from the signed chain, and a call that is
// about to reach its downstream reserves first, then commits on success or
// releases on failure.

// RegisterChainCaps merges the P2 `budgets` BudgetRefs carried by every hop of
// the chain into the store. Caps are additive (a key removed from the chain is
// not removed from the store), and one key declared more than once keeps the
// strictest cap; a unit conflict is refused.
func (s *BudgetStore) RegisterChainCaps(chain []Delegation) error {
	refs, err := budgetCapsFromChain(chain)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if err := s.SetCap(ref.Key, ref.Cap); err != nil {
			return err
		}
	}
	return nil
}

// budgetCapsFromChain reads every hop's constraints.budgets and returns one
// strictest-wins BudgetRef per key, sorted for determinism.
func budgetCapsFromChain(chain []Delegation) ([]BudgetRef, error) {
	merged := map[string]BudgetCap{}
	for i, hop := range chain {
		raw, ok := hop.Constraints["budgets"]
		if !ok {
			continue
		}
		list, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("chain hop %d: budgets must be a list of {key, cap}", i+1)
		}
		for j, item := range list {
			entry := AsMap(item)
			if entry == nil {
				return nil, fmt.Errorf("chain hop %d budgets[%d]: must be an object", i+1, j)
			}
			key := stringField(entry, "key")
			if _, err := budgetAncestorKeys(key); err != nil {
				return nil, fmt.Errorf("chain hop %d budgets[%d]: %w", i+1, j, err)
			}
			capMap := AsMap(entry["cap"])
			if capMap == nil {
				return nil, fmt.Errorf("chain hop %d budgets[%d]: cap {amount, unit} is required", i+1, j)
			}
			amount, err := exactInt64(capMap["amount"])
			if err != nil || amount < 0 {
				return nil, fmt.Errorf("chain hop %d budgets[%d]: cap amount must be non-negative integer minor units", i+1, j)
			}
			unit := stringField(capMap, "unit")
			if unit == "" {
				return nil, fmt.Errorf("chain hop %d budgets[%d]: cap unit is required", i+1, j)
			}
			if previous, ok := merged[key]; ok {
				if previous.Unit != unit {
					return nil, fmt.Errorf("budget key %q is declared with units %q and %q",
						key, previous.Unit, unit)
				}
				if amount >= previous.Amount {
					continue
				}
			}
			merged[key] = BudgetCap{Amount: amount, Unit: unit}
		}
	}
	keys := make([]string, 0, len(merged))
	for key := range merged {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	refs := make([]BudgetRef, 0, len(keys))
	for _, key := range keys {
		refs = append(refs, BudgetRef{Key: key, Cap: merged[key]})
	}
	return refs, nil
}

// startBudgetHeartbeat keeps a reservation alive while a downstream call runs:
// every TTL/3 it pushes the expiry forward, so a successful call that outlives
// the original TTL still commits its real spend. The returned stop function is
// idempotent and waits for the heartbeat to exit before a settle runs.
//
// Tradeoff: one goroutine and one short write per TTL/3 during the call, and a
// process that stalls past the TTL (or dies) still loses the hold - nothing can
// charge a spend whose process never observed the success. Abandoned holds are
// still reclaimed by the TTL, which is why the hold is extended rather than
// the TTL check removed from Commit.
func startBudgetHeartbeat(store *BudgetStore, reservation *BudgetReservation) func() {
	if store == nil || reservation == nil {
		return func() {}
	}
	interval := store.ttl() / 3
	if interval <= 0 {
		interval = time.Second
	}
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				// Best effort: a lost hold surfaces at the settle below as a
				// commit/release failure, never as a silent pass.
				_ = store.Extend(reservation.Token, reservation.EnvelopeDigest)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			<-finished
		})
	}
}

// reserveActionBudget reserves the action's spend against its budget key when
// the gate has a store. A nil reservation means the action spends nothing
// (no budget key, no amount, or a zero amount).
func (w *MCPWrapper) reserveActionBudget(action map[string]any) (*BudgetReservation, error) {
	store := w.config.BudgetStore
	if store == nil {
		return nil, nil
	}
	key := stringField(action, "budget_key")
	raw, ok := action["amount"]
	if key == "" || !ok {
		return nil, nil
	}
	unit, capped, err := store.PathUnit(key)
	if err != nil {
		return nil, err
	}
	if !capped {
		return nil, &BudgetError{Code: ChainErrBudget, Detail: fmt.Sprintf(
			"no cap covers budget key %q; refusing an unbounded reservation", key)}
	}
	if currency := stringField(action, "currency"); currency != "" && currency != unit {
		return nil, &BudgetError{Code: ChainErrIndeterminate, Detail: fmt.Sprintf(
			"action currency %q does not match the budget unit %q", currency, unit)}
	}
	amount, err := minorUnitsOf(raw, unit)
	if err != nil {
		return nil, &BudgetError{Code: ChainErrIndeterminate, Detail: err.Error()}
	}
	if amount == 0 {
		return nil, nil
	}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		return nil, err
	}
	return store.Reserve(key, amount, digest)
}

// minorUnitsOf converts a major-unit amount to integer minor units of unit,
// exactly (no float) and with an int64 overflow check (P2-R10).
func minorUnitsOf(value any, unit string) (int64, error) {
	decimals, err := unitDecimals(unit)
	if err != nil {
		return 0, err
	}
	amount, err := toDecimal(value)
	if err != nil {
		return 0, err
	}
	scale := int64(1)
	for i := 0; i < decimals; i++ {
		scale *= 10
	}
	scaled := new(big.Rat).Mul(amount, new(big.Rat).SetInt64(scale))
	if !scaled.IsInt() {
		return 0, fmt.Errorf("amount %s is not a whole number of %s minor units",
			amount.FloatString(decimals+2), unit)
	}
	if scaled.Sign() < 0 {
		return 0, fmt.Errorf("amount must not be negative")
	}
	numerator := scaled.Num()
	if !numerator.IsInt64() {
		return 0, fmt.Errorf("amount overflows int64 minor units")
	}
	return numerator.Int64(), nil
}

// unitDecimals is the minor-unit scale of a known unit. Unknown units are
// refused, never guessed (P2-R10).
func unitDecimals(unit string) (int, error) {
	switch unit {
	case "USD", "EUR", "GBP":
		return 2, nil
	}
	return 0, fmt.Errorf("unit %q has no known minor-unit scale", unit)
}
