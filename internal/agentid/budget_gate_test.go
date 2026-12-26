package agentid

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// budgetEntry is one P2 §3 BudgetRef in wire form: a path-structured key and a
// cap in integer minor units of one unit.
func budgetEntry(key string, minorUnits int64) map[string]any {
	return map[string]any{"key": key, "cap": map[string]any{"amount": minorUnits, "unit": "USD"}}
}

// budgetWrapper builds a two-hop chain whose hops carry the given budget refs,
// a tool that spends through budget_key org/team/agent/session, and the store.
func budgetWrapper(t *testing.T, store *BudgetStore, downstreamURL string, hopBudgets [][]any) *MCPWrapper {
	t.Helper()
	t.Setenv("BUDGET_TEST_CREDENTIAL", "budget-secret")
	subject := map[string]any{"type": "human", "id": "usr_budget"}
	rootSigner, rootPub := newSigner(t, "budget_root")
	childSigner, _ := newSigner(t, "budget_child")
	constraints := func(budgets []any) map[string]any {
		c := map[string]any{"permissions": []any{
			map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}}}
		if budgets != nil {
			c["budgets"] = budgets
		}
		return c
	}
	root, err := CreateDelegation(nil, subject, "marketing-agent", constraints(hopBudgets[0]),
		"2030-01-01T00:00:00Z", DelegationOptions{
			Signer: rootSigner, ActorPublicPEM: subPubBytes(t, childSigner)})
	if err != nil {
		t.Fatal(err)
	}
	child, err := CreateDelegation(nil, subject, "spender-agent", constraints(hopBudgets[1]),
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: childSigner, Parent: &root})
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
			AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, BudgetKey: "org/team/agent/session",
			DownstreamURL: downstreamURL, CredentialEnv: "BUDGET_TEST_CREDENTIAL",
		}},
		Chain: []Delegation{root, child}, Profile: mcpTestProfile(),
		RootKeyPEM: rootPub, Signer: childSigner, BudgetStore: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	return wrapper
}

// The real decision path reserves before the downstream effect and commits on
// success: a second call that would breach any ancestor cap is denied with
// AT-E004 and never reaches the downstream.
func TestMCPBudgetBlocksSecondCallAtAncestorCap(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"order_id":"b1"}`))
	}))
	defer server.Close()
	store := openTestBudgetStore(t)
	// A child hop must carry every parent budget key (attenuation), so the
	// child repeats the ancestors at the same caps and adds its own.
	wrapper := budgetWrapper(t, store, server.URL, [][]any{
		{budgetEntry("org", 200000), budgetEntry("org/team", 200000)},
		{budgetEntry("org", 200000), budgetEntry("org/team", 200000), budgetEntry("org/team/agent", 200000)},
	})

	first := callRPC(wrapper, 1, map[string]any{"amount": 2000, "currency": "USD"})
	if AsMap(first["result"]) == nil {
		t.Fatalf("first $2,000 call denied: %+v", first)
	}
	if calls.Load() != 1 {
		t.Fatalf("downstream calls = %d, want 1", calls.Load())
	}
	if got := availableAt(t, store, "org"); got != 0 {
		t.Fatalf("org available = %d, want 0", got)
	}

	// The second call must be a DISTINCT action: an identical call shares the
	// generated action nonce and is denied earlier as a replay (P3-R05), which
	// would mask the cap path this test is about. $1,900 still exceeds the $0
	// left at every ancestor.
	second := callRPC(wrapper, 2, map[string]any{"amount": 1900, "currency": "USD"})
	errObject := AsMap(second["error"])
	if errObject == nil || !strings.Contains(stringField(errObject, "message"), "budget_exceeded") {
		t.Fatalf("second call = %+v, want a budget_exceeded denial", second)
	}
	if stringField(AsMap(errObject["data"]), "receipt_id") == "" {
		t.Fatal("budget denial carries no receipt id")
	}
	if calls.Load() != 1 {
		t.Fatalf("denied call reached downstream: calls = %d", calls.Load())
	}
	if got := availableAt(t, store, "org/team/agent"); got != 0 {
		t.Fatalf("org/team/agent available = %d, want 0", got)
	}
}

// A downstream failure releases the reservation: the budget is available
// again and the retry succeeds and commits.
func TestMCPBudgetReleasesWhenDownstreamFails(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"order_id":"b2"}`))
	}))
	defer server.Close()
	store := openTestBudgetStore(t)
	// The child repeats the parent's key at the same cap (a removed key
	// would be an attenuation violation).
	wrapper := budgetWrapper(t, store, server.URL, [][]any{
		{budgetEntry("org/team/agent", 100000)},
		{budgetEntry("org/team/agent", 100000)},
	})

	first := callRPC(wrapper, 1, map[string]any{"amount": 500, "currency": "USD"})
	if AsMap(first["error"]) == nil {
		t.Fatalf("downstream failure should surface: %+v", first)
	}
	if got := availableAt(t, store, "org/team/agent"); got != 100000 {
		t.Fatalf("reservation not released: available = %d, want 100000", got)
	}
	second := callRPC(wrapper, 2, map[string]any{"amount": 500, "currency": "USD"})
	if AsMap(second["result"]) == nil {
		t.Fatalf("retry after release denied: %+v", second)
	}
	if got := availableAt(t, store, "org/team/agent"); got != 50000 {
		t.Fatalf("committed reservation not charged: available = %d, want 50000", got)
	}
}

// A successful downstream that outlives the reservation TTL is still charged:
// the heartbeat keeps the hold alive while the call runs (without it the TTL
// reclaims the row and the real spend is lost).
func TestMCPBudgetCountsSlowSuccessfulCallPastTTL(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		_, _ = w.Write([]byte(`{"order_id":"slow"}`))
	}))
	defer server.Close()
	store := openTestBudgetStore(t)
	store.TTL = 2 * time.Second
	wrapper := budgetWrapper(t, store, server.URL, [][]any{
		{budgetEntry("org/team/agent", 100000)},
		{budgetEntry("org/team/agent", 100000)},
	})
	go func() {
		time.Sleep(2500 * time.Millisecond) // past the reservation TTL
		close(release)
	}()
	response := callRPC(wrapper, 1, map[string]any{"amount": 500, "currency": "USD"})
	if AsMap(response["result"]) == nil {
		t.Fatalf("a successful slow call was refused: %+v", response)
	}
	if got := availableAt(t, store, "org/team/agent"); got != 50000 {
		t.Fatalf("available = %d, want 50000: the slow call's spend was not charged", got)
	}
}

// A tool that spends through a budget key with no cap anywhere on the path is
// denied rather than silently unbounded when the store is configured.
func TestMCPBudgetDeniesUncappedSpend(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	store := openTestBudgetStore(t)
	wrapper := budgetWrapper(t, store, server.URL, [][]any{nil, nil})

	response := callRPC(wrapper, 1, map[string]any{"amount": 10, "currency": "USD"})
	errObject := AsMap(response["error"])
	if errObject == nil || !strings.Contains(stringField(errObject, "message"), "budget_exceeded") {
		t.Fatalf("uncapped spend = %+v, want an %s denial", response, ChainErrBudget)
	}
	if calls.Load() != 0 {
		t.Fatal("uncapped spend reached downstream")
	}
}
