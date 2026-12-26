package integration

import (
	"strings"
	"testing"
)

// Scenario: a numeric predicate cannot be satisfied by a string, and the
// failure must be a type error the auditor can re-derive. A Type Profile is
// the sanctioned escape hatch for application-specific attribute types.
func TestScenarioPredicateTypingAndTypeProfile(t *testing.T) {
	w := NewWorld(t)

	bad := w.TypedCall(map[string]any{"rows": "many"}, nil)
	if bad == nil {
		t.Fatal("typed evaluation stub still active")
	}
	errObject := bad["error"]
	// P11-R11: the agent-facing denial is coarse (reason code only); the
	// full PR-E004 type-error detail is re-derivable from the receipt.
	if errObject == nil || !strings.Contains(spanSetJSON([]map[string]any{AsMapValue(errObject)}), "denied_indeterminate") {
		t.Fatalf("non-numeric value was not rejected with a coarse code: %+v", bad)
	}
	receipt := w.typedLedger.Receipts[len(w.typedLedger.Receipts)-1]
	if !strings.Contains(spanSetJSON([]map[string]any{receipt.Decision}), "PR-E004") {
		t.Fatalf("receipt decision lost the PR-E004 type-error detail: %+v", receipt.Decision)
	}

	profile := map[string]any{
		"attributes": map[string]any{
			"/attributes/priority": "enum",
		},
		"enum_values": map[string]any{
			"/attributes/priority": []any{"low", "high"},
		},
	}
	allowed := w.TypedCall(map[string]any{"priority": "high"}, profile)
	if allowed == nil || AsMapValue(allowed["error"]) != nil {
		t.Fatalf("typed enum value rejected: %+v", allowed)
	}
}
