package agentid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// This file is the P3-R08 slice: when the budget store is unavailable, a
// consequential action is denied (with a receipt) and a read proceeds only
// under the explicit read policy - the action carries no budget spend, so the
// store is never consulted for it. The unavailable store is real (the SQLite
// handle is closed, or its cap table is gone), never a mock.

// callToolRPC sends one tools/call for a named tool through the real JSON-RPC
// path.
func callToolRPC(t *testing.T, wrapper *MCPWrapper, id int, tool string, args map[string]any) map[string]any {
	t.Helper()
	request, err := DecodeJSON(MCPRequestJSON(id, tool, args))
	if err != nil {
		t.Fatal(err)
	}
	return wrapper.HandleRPC(context.Background(), AsMap(request))
}

// unavailableBudgetWrapper builds one chain granted three tools against one
// downstream: a spending side-effect tool, a spend-free read tool, and a tool
// that is labelled read but carries a budget key and an amount (so the "read"
// label alone can never bypass the budget decision).
func unavailableBudgetWrapper(t *testing.T, store *BudgetStore, downstreamURL string) (*MCPWrapper, *atomic.Int64) {
	t.Helper()
	t.Setenv("UNAVAIL_CREDENTIAL", "unavail-secret")
	var calls atomic.Int64
	subject := map[string]any{"type": "human", "id": "usr_unavail"}
	rootSigner, rootPub := newSigner(t, "unavail_root")
	childSigner, _ := newSigner(t, "unavail_child")
	constraints := func(budgets []any) map[string]any {
		c := map[string]any{"permissions": []any{
			map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"},
			map[string]any{"action": "support.ticket.lookup", "system": "zendesk"},
			map[string]any{"action": "report.export", "system": "analytics"},
		}}
		if budgets != nil {
			c["budgets"] = budgets
		}
		return c
	}
	root, err := CreateDelegation(nil, subject, "marketing-agent",
		constraints([]any{budgetEntry("org/team/agent", 100000)}),
		"2030-01-01T00:00:00Z", DelegationOptions{
			Signer: rootSigner, ActorPublicPEM: subPubBytes(t, childSigner)})
	if err != nil {
		t.Fatal(err)
	}
	child, err := CreateDelegation(nil, subject, "spender-agent",
		constraints([]any{budgetEntry("org/team/agent", 100000)}),
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: childSigner, Parent: &root})
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{
			{
				Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
				AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect,
				Provenance: ProvenanceTrusted, BudgetKey: "org/team/agent/session",
				DownstreamURL: downstreamURL, CredentialEnv: "UNAVAIL_CREDENTIAL",
			},
			{
				Name: "read_ticket", Action: "support.ticket.lookup", System: "zendesk",
				Stage: StageRead, Provenance: ProvenanceTrusted,
				DownstreamURL: downstreamURL, CredentialEnv: "UNAVAIL_CREDENTIAL",
			},
			{
				Name: "read_labelled_but_spends", Action: "report.export", System: "analytics",
				AllowedArgs: []string{"amount", "currency"}, Stage: StageRead,
				Provenance: ProvenanceTrusted, BudgetKey: "org/team/agent/session",
				DownstreamURL: downstreamURL, CredentialEnv: "UNAVAIL_CREDENTIAL",
			},
		},
		Chain: []Delegation{root, child}, Profile: mcpTestProfile(),
		RootKeyPEM: rootPub, Signer: childSigner, BudgetStore: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	return wrapper, &calls
}

// makeBudgetStoreUnavailable breaks the store in a real way: the handle is
// closed, or the cap table it reads is gone.
func makeBudgetStoreUnavailable(t *testing.T, store *BudgetStore, how string) {
	t.Helper()
	switch how {
	case "closed":
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	case "corrupt":
		if _, err := store.db.Exec(`DROP TABLE budget_cap`); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown unavailability %q", how)
	}
}

// A consequential action with an unavailable store is denied with a receipt
// and never reaches the downstream.
func TestMCPBudgetUnavailableStoreDeniesConsequentialWithReceipt(t *testing.T) {
	for _, how := range []string{"closed", "corrupt"} {
		t.Run(how, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{}`))
			}))
			defer server.Close()
			store := openTestBudgetStore(t)
			wrapper, calls := unavailableBudgetWrapper(t, store, server.URL)
			makeBudgetStoreUnavailable(t, store, how)

			response := callToolRPC(t, wrapper, 1, "purchase_ad_credit",
				map[string]any{"amount": 500, "currency": "USD"})
			errObject := AsMap(response["error"])
			if errObject == nil {
				t.Fatalf("a consequential action proceeded with an unavailable budget store: %+v", response)
			}
			if !strings.Contains(stringField(errObject, "message"), "blocked") {
				t.Fatalf("denial = %q, want a blocked budget decision", stringField(errObject, "message"))
			}
			if stringField(AsMap(errObject["data"]), "receipt_id") == "" {
				t.Fatal("the denial carries no receipt id")
			}
			if calls.Load() != 0 {
				t.Fatal("the denied action reached the downstream")
			}
		})
	}
}

// A spend-free read is not a budget decision: with the same unavailable
// store it proceeds under the explicit read policy (it carries no spend, so
// the store is never consulted).
func TestMCPBudgetUnavailableStoreAllowsSpendFreeRead(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tickets":[]}`))
	}))
	defer server.Close()
	store := openTestBudgetStore(t)
	wrapper, _ := unavailableBudgetWrapper(t, store, server.URL)
	makeBudgetStoreUnavailable(t, store, "closed")

	response := callToolRPC(t, wrapper, 2, "read_ticket", map[string]any{})
	if AsMap(response["result"]) == nil {
		t.Fatalf("a spend-free read was blocked by the unavailable budget store: %+v", response)
	}
}

// The read exception is the absence of spend, never the stage label: a tool
// labelled read that carries a budget key and an amount is still a budget
// decision, and it is denied when the store is unavailable.
func TestMCPBudgetUnavailableStoreDeniesReadLabelledSpend(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	store := openTestBudgetStore(t)
	wrapper, calls := unavailableBudgetWrapper(t, store, server.URL)
	makeBudgetStoreUnavailable(t, store, "corrupt")

	response := callToolRPC(t, wrapper, 3, "read_labelled_but_spends",
		map[string]any{"amount": 100, "currency": "USD"})
	errObject := AsMap(response["error"])
	if errObject == nil {
		t.Fatalf("a read-labelled spend bypassed the unavailable store: %+v", response)
	}
	if stringField(AsMap(errObject["data"]), "receipt_id") == "" {
		t.Fatal("the denial carries no receipt id")
	}
	if calls.Load() != 0 {
		t.Fatal("the denied action reached the downstream")
	}
}
