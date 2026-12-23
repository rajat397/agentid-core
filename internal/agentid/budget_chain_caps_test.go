package agentid

import "testing"

// This file is the reload/retire half of P2-R05: the registered caps follow the
// current signed chain, while the consumption history is never deleted. A cap
// that a newer mandate removed stops applying to new reservations; if the key
// is restored, everything spent in the meantime counts again.

// chainWithBudgetRefs builds the chain shape RegisterChainCaps reads: one hop
// carrying the given P2 budgets. Only constraints.budgets is consumed, so a
// minimal hop is a faithful unit fixture; the reload test drives the same rule
// through real compiled chains.
func chainWithBudgetRefs(refs ...BudgetRef) []Delegation {
	budgets := make([]any, len(refs))
	for i, ref := range refs {
		budgets[i] = map[string]any{
			"key": ref.Key,
			"cap": map[string]any{"amount": ref.Cap.Amount, "unit": ref.Cap.Unit},
		}
	}
	return []Delegation{{Constraints: map[string]any{"budgets": budgets}}}
}

// A registered cap follows the current chain: a key removed by a newer chain
// stops applying to new reservations, and restoring it brings its history back
// (removing a cap is never a way to launder past spend).
func TestBudgetCapsFollowTheRegisteredChain(t *testing.T) {
	store := openTestBudgetStore(t)
	firstDigest := DigestSHA256([]byte("envelope-first"))
	if err := store.RegisterChainCaps(chainWithBudgetRefs(BudgetRef{Key: "agent/root", Cap: usd(1000)})); err != nil {
		t.Fatal(err)
	}
	first, err := store.Reserve("agent/root/session", 600, firstDigest)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Commit(first.Token, firstDigest); err != nil {
		t.Fatal(err)
	}

	// The newer chain drops agent/root and caps the reservation leaf instead.
	// The leaf already carries the first reservation's history, so it is
	// capped high enough that only the retired root could still block.
	if err := store.RegisterChainCaps(chainWithBudgetRefs(BudgetRef{Key: "agent/root/session", Cap: usd(2000)})); err != nil {
		t.Fatal(err)
	}
	if _, capped, err := store.Available("agent/root"); err != nil || capped {
		t.Fatalf("a cap removed by the newer chain still applies: capped=%v err=%v", capped, err)
	}
	// 500 does not fit the retired 1000 cap's remaining 400, so only a store
	// that really stopped applying the removed cap admits it.
	secondDigest := DigestSHA256([]byte("envelope-second"))
	second, err := store.Reserve("agent/root/session", 500, secondDigest)
	if err != nil {
		t.Fatalf("the removed cap still blocked a new reservation: %v", err)
	}
	if err := store.Commit(second.Token, secondDigest); err != nil {
		t.Fatal(err)
	}

	// Restored: the 600 committed before the removal plus the 500 spent while
	// the key was retired both count against the cap (1200 - 1100 = 100).
	if err := store.RegisterChainCaps(chainWithBudgetRefs(BudgetRef{Key: "agent/root", Cap: usd(1200)})); err != nil {
		t.Fatal(err)
	}
	if got := availableAt(t, store, "agent/root"); got != 100 {
		t.Fatalf("restored cap available = %d, want 100 (1200 - 600 before - 500 while retired)", got)
	}
	if _, err := store.Reserve("agent/root/session", 101, DigestSHA256([]byte("envelope-third"))); err == nil {
		t.Fatal("a reservation past the restored cap succeeded")
	} else if !hasBudgetCode(err, ChainErrBudget) {
		t.Fatalf("reservation error = %v, want %s", err, ChainErrBudget)
	}

	// An empty chain retires everything, and a reservation is then refused as
	// unbounded (fail closed), never silently allowed.
	if err := store.RegisterChainCaps(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reserve("agent/root/session", 1, DigestSHA256([]byte("envelope-fourth"))); err == nil {
		t.Fatal("an uncapped reservation succeeded after every cap was retired")
	} else if !hasBudgetCode(err, ChainErrBudget) {
		t.Fatalf("reservation error = %v, want %s", err, ChainErrBudget)
	}
}
