package agentid

import (
	"testing"
)

// This file proves the P3-A evaluator is not just a library: the validator's
// decision path consumes it, so every truth-table vector keeps its meaning
// after the permission match and the combination rule are applied.

// decisionAction flattens the truth view into one action request: the
// envelope's attributes are the non-reserved action keys, exactly as the MCP
// path builds them.
func decisionAction(t *testing.T) map[string]any {
	t.Helper()
	action := map[string]any{
		"action": "support.ticket.resolve", "system": "zendesk",
		"resource_type": "ticket", "resource_id": "t1",
	}
	for key, value := range truthView(t)["attributes"].(map[string]any) {
		action[key] = value
	}
	return action
}

// rawPredicateOf renders a truth-table atom back into the signed predicate
// JSON the chain carries, so the table drives the decision path itself.
func rawPredicateOf(atom Atom) map[string]any {
	raw := map[string]any{"type": atom.Type, "path": atom.Path}
	if atom.Unit != "" {
		raw["unit"] = atom.Unit
	}
	switch atom.Type {
	case "eq":
		operand := atom.Operand
		if _, isFloat := operand.(float64); isFloat {
			// The row's malformed input is the observed float attribute; a
			// float operand cannot be signed, so the predicate carries its
			// spelling and the observed value is refused first.
			operand = atom.Value
		}
		raw["value"] = operand
	case "in":
		raw["values"] = atom.Values
	case "max", "min":
		raw["value"] = atom.Value
	case "window":
		raw["start"], raw["end"] = atom.Start, atom.End
		if atom.Boundary != "" {
			raw["boundary"] = atom.Boundary
		}
	case "sum_max":
		raw["max"], raw["key"] = atom.Max, atom.Key
	case "cosign_above":
		raw["value"] = atom.Value
	}
	return raw
}

// decisionWithOnePredicate signs one hop granting the truth action with the
// given predicate and validates the truth action against it. A predicate the
// issuer refuses yields the invalid verdict: it can never reach a decision.
func decisionWithOnePredicate(t *testing.T, predicate map[string]any) ValidationResult {
	t.Helper()
	signer, pub := newSigner(t, "decision_key")
	constraints := map[string]any{
		"permissions": []any{map[string]any{
			"action": "support.ticket.resolve", "system": "zendesk"}},
		"predicates": []any{predicate},
	}
	leaf, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "usr"},
		"agent", constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer})
	if err != nil {
		return ValidationResult{Outcome: "invalid", Reason: err.Error()}
	}
	return Validate([]Delegation{leaf}, decisionAction(t), ExampleProfile(), pub,
		ValidationOptions{At: stringValue(truthView(t)["time"])})
}

// expectedDecisionOutcome projects one truth-table row onto the decision
// verdict. A row the parser refuses before evaluation is still a deny
// (invalid); the budget/approval kinds refine an Indeterminate with the
// ledger/approval evidence the decision path adds.
func expectedDecisionOutcome(t *testing.T, row truthRow) string {
	t.Helper()
	if _, err := parseAtom(rawPredicateOf(row.atom)); err != nil {
		return "invalid"
	}
	switch row.want {
	case EvalTrue:
		return "valid"
	case EvalFalse:
		return "invalid"
	}
	local, _ := EvaluateAtom(row.atom, truthView(t))
	switch local.Code {
	case EvalCodeBudgetRequired:
		return "valid" // under the cap, empty ledger
	case EvalCodeApprovalRequired:
		return "indeterminate" // above the threshold, no approval supplied
	}
	return "indeterminate"
}

// TestTruthTableVectorsHoldThroughTheDecisionPath runs every P3-A truth-table
// row through the real validator: the typed outcome must survive the
// permission-match element and the deny-overrides combination.
func TestTruthTableVectorsHoldThroughTheDecisionPath(t *testing.T) {
	for kind, rows := range loadPredicateVectors(t).kinds {
		for _, row := range rows {
			t.Run(kind+"/"+row.name, func(t *testing.T) {
				result := decisionWithOnePredicate(t, rawPredicateOf(row.atom))
				want := expectedDecisionOutcome(t, row)
				if result.Outcome != want {
					t.Fatalf("outcome = %s (%s), want %s", result.Outcome, result.Reason, want)
				}
			})
		}
	}
}

// TestDecisionPathRejectsStringAsNumericBound is the R03 negative control at
// the decision path: a numeric-looking string never satisfies a numeric bound,
// and it is a deny either way.
func TestDecisionPathRejectsStringAsNumericBound(t *testing.T) {
	predicate := map[string]any{"type": "max", "path": "/attributes/count", "value": "50"}
	if result := validateWithAction(t, predicate, decisionAction(t)); result.Outcome != "valid" {
		t.Fatalf("exact int count = %s (%s), want valid", result.Outcome, result.Reason)
	}
	asText := decisionAction(t)
	asText["count"] = "5" // the same value, spelled as a string
	if result := validateWithAction(t, predicate, asText); result.Outcome != "indeterminate" {
		t.Fatalf("string count = %s (%s), want indeterminate", result.Outcome, result.Reason)
	}
}

// TestDecisionPathWindowUndeclaredConvention: R09 - a window without a declared
// boundary convention is Indeterminate, never an implicit closed window.
func TestDecisionPathWindowUndeclaredConvention(t *testing.T) {
	result := decisionWithOnePredicate(t, map[string]any{
		"type": "window", "path": "/time",
		"start": "2026-12-01T00:00:00Z", "end": "2027-01-01T00:00:00Z"})
	if result.Outcome != "indeterminate" {
		t.Fatalf("undeclared window convention = %s (%s), want indeterminate",
			result.Outcome, result.Reason)
	}
	declared := decisionWithOnePredicate(t, map[string]any{
		"type": "window", "path": "/time", "boundary": WindowHalfOpen,
		"start": "2026-12-01T00:00:00Z", "end": "2027-01-01T00:00:00Z"})
	if declared.Outcome != "valid" {
		t.Fatalf("declared half-open window = %s (%s), want valid", declared.Outcome, declared.Reason)
	}
}

// TestDecisionPathNaiveTimestamp: R04 - a timestamp without a zone is never
// assumed to be UTC; it is Indeterminate.
func TestDecisionPathNaiveTimestamp(t *testing.T) {
	result := decisionWithOnePredicate(t, map[string]any{
		"type": "window", "path": "/attributes/naive_time", "boundary": WindowHalfOpen,
		"start": "2026-12-01T00:00:00Z", "end": "2027-01-01T00:00:00Z"})
	if result.Outcome != "indeterminate" {
		t.Fatalf("naive timestamp = %s (%s), want indeterminate", result.Outcome, result.Reason)
	}
}

// TestDecisionPathUnitMismatch: R03 - unit X never compares to unit Y.
func TestDecisionPathUnitMismatch(t *testing.T) {
	result := decisionWithOnePredicate(t, map[string]any{
		"type": "max", "path": "/attributes/amount", "value": "3000", "unit": "USD-minor"})
	if result.Outcome != "indeterminate" {
		t.Fatalf("unit mismatch = %s (%s), want indeterminate", result.Outcome, result.Reason)
	}
}

// TestDecisionPathMoneyInMinorUnits: money is whole minor units with an
// explicit currency, and a value that is not exactly representable denies.
func TestDecisionPathMoneyInMinorUnits(t *testing.T) {
	predicate := map[string]any{
		"type": "max", "path": "/attributes/amount", "value": "20000", "unit": "USD-minor"}
	// The truth action's amount is a bare number: no currency, so the money
	// bound cannot compare it.
	if result := validateWithAction(t, predicate, decisionAction(t)); result.Outcome != "indeterminate" {
		t.Fatalf("unitless amount = %s (%s), want indeterminate", result.Outcome, result.Reason)
	}
	exact := decisionAction(t)
	exact["amount"] = map[string]any{"kind": "int", "unit": "USD-minor", "value": "10000"}
	if result := validateWithAction(t, predicate, exact); result.Outcome != "valid" {
		t.Fatalf("exact money = %s (%s), want valid", result.Outcome, result.Reason)
	}
	partial := decisionAction(t)
	partial["amount"] = map[string]any{"kind": "decimal", "unit": "USD-minor", "value": "0.5"}
	if result := validateWithAction(t, predicate, partial); result.Outcome != "indeterminate" {
		t.Fatalf("fractional minor unit = %s (%s), want indeterminate", result.Outcome, result.Reason)
	}
}

// validateWithAction is decisionWithOnePredicate for a caller-chosen action.
func validateWithAction(t *testing.T, predicate, action map[string]any) ValidationResult {
	t.Helper()
	signer, pub := newSigner(t, "decision_action_key")
	leaf, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "usr"},
		"agent", map[string]any{
			"permissions": []any{map[string]any{
				"action": "support.ticket.resolve", "system": "zendesk"}},
			"predicates": []any{predicate},
		}, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	return Validate([]Delegation{leaf}, action, ExampleProfile(), pub,
		ValidationOptions{At: stringValue(truthView(t)["time"])})
}
