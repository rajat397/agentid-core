package agentid

import (
	"context"
	"database/sql"
	"errors"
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

// RegisterChainCaps reconciles the store's caps with the P2 `budgets`
// BudgetRefs carried by every hop of the current signed chain, in one
// transaction. A key the chain carries is registered (one key declared more
// than once keeps the strictest cap; a unit conflict is refused), and a key
// the chain no longer carries is retired: it stops applying to new
// reservations, while its consumption history is kept, so restoring the key
// later still counts everything spent under it in the meantime.
func (s *BudgetStore) RegisterChainCaps(chain []Delegation) error {
	if s == nil || s.db == nil {
		return errors.New("budget: nil store")
	}
	refs, err := budgetCapsFromChain(chain)
	if err != nil {
		return err
	}
	return s.withTx(func(conn *sql.Conn) error {
		// Retire first, then activate: the active set is exactly this chain.
		if _, err := conn.ExecContext(context.Background(),
			`UPDATE budget_cap SET active = 0`); err != nil {
			return err
		}
		for _, ref := range refs {
			if _, err := conn.ExecContext(context.Background(), budgetCapUpsert,
				ref.Key, ref.Cap.Amount, ref.Cap.Unit); err != nil {
				return err
			}
		}
		return nil
	})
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
// Tradeoff: one goroutine and one short write per TTL/3 during the call. The
// heartbeat only keeps a live call's hold current; a process that dies mid-call
// stops extending, and the durable in_flight row stays charged (never
// reclaimed by the TTL) until receipt evidence or an operator resolves it.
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

// productionSpendAuthority reports whether a config authorizes consequential
// spend through the cumulative budget machinery: the chain carries budget
// caps (P2 BudgetRefs) or a sum_max predicate, or a tool mapping carries a
// budget key (the reservation path). It is the spend-capable half of the
// production gate rule (founder decision 1): a production gate with spend
// authority and no durable store must not load, because the predicates alone
// do not bound cumulative spend. The empty string means no spend authority,
// so a non-spend production gate needs no store.
func productionSpendAuthority(config MCPWrapperConfig) (string, error) {
	refs, err := budgetCapsFromChain(config.Chain)
	if err != nil {
		return "", err
	}
	if len(refs) > 0 {
		return "its delegation chain carries budget caps", nil
	}
	if len(config.Chain) > 0 {
		if _, atoms, err := Normalize(config.Chain[len(config.Chain)-1].Constraints); err == nil {
			for _, atom := range atoms {
				if atom.Type == "sum_max" {
					return "its delegation carries a sum_max predicate", nil
				}
			}
		}
	}
	for _, tool := range config.Tools {
		if tool.BudgetKey != "" {
			return "a tool mapping carries a budget key", nil
		}
		for _, arg := range tool.AllowedArgs {
			if arg == "amount" {
				return "a tool mapping accepts an amount argument", nil
			}
		}
	}
	return "", nil
}

// reserveActionBudget reserves the action's spend against its budget key when
// the gate has a store. A nil reservation means the action spends nothing
// (no budget key, no amount, or a zero amount).
func (w *MCPWrapper) reserveActionBudget(action map[string]any) (*BudgetReservation, error) {
	store := w.config.BudgetStore
	if store == nil {
		// Decision-time backstop for founder decision 1: a production
		// wrapper that somehow loaded without a store (hand-built config,
		// reload race) still fails closed on an actual spend. Non-production
		// fleets keep the local predicates-only path by existing semantics.
		if w.config.Fleet == "production" {
			if raw, ok := action["amount"]; ok && (stringField(action, "budget_key") != "" || stringField(action, "currency") != "") {
				if amount, err := toDecimal(raw); err != nil || amount.Sign() != 0 {
					return nil, &BudgetError{Code: ChainErrBudget, Detail: fmt.Sprintf(
						"production spend requires a durable budget store; refusing spend on budget key %q without one (PR-E006)",
						stringField(action, "budget_key"))}
				}
			}
		}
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
	// P3-R05: the action nonce makes the consumption idempotent, so a retried
	// call can never charge twice. mcp.go always stamps one on the action; an
	// action without one is refused by the store rather than charged blindly.
	return store.ReserveAction(key, amount, digest, stringField(action, "nonce"))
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
