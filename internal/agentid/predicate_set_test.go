package agentid

import (
	"testing"
)

// This file is the set half of the P3-R04 slice: the tagged union's set kind
// now has equality. A set compares by membership, never by order, and an
// element pair of different kinds is Indeterminate, never silently unequal.

func TestSetEqualityIsOrderInsensitive(t *testing.T) {
	cases := []struct {
		name     string
		observed any
		operand  any
		want     EvalOutcome
	}{
		{"same members, different order", []any{"eu", "us"}, []any{"us", "eu"}, EvalTrue},
		{"different member", []any{"eu", "us"}, []any{"us"}, EvalFalse},
		{"numbers match regardless of order", []any{1, 2}, []any{2, 1}, EvalTrue},
		{"mixed kinds match as members", []any{"eu", 1}, []any{1, "eu"}, EvalTrue},
		{"duplicates are not members", []any{"a", "a"}, []any{"a", "b"}, EvalFalse},
		{"duplicates collapse", []any{"a", "a"}, []any{"a"}, EvalTrue},
		{"missing member despite duplicates", []any{"a"}, []any{"a", "a"}, EvalTrue},
		{"empty sets are equal", []any{}, []any{}, EvalTrue},
		{"nested sets compare recursively", []any{[]any{"x", "y"}}, []any{[]any{"y", "x"}}, EvalTrue},
		{"no comparable member is indeterminate", []any{"eu"}, []any{1}, EvalIndeterminate},
		{"set against a scalar is indeterminate", []any{"eu"}, "eu", EvalIndeterminate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			view := map[string]any{"attributes": map[string]any{"v": tc.observed}}
			atom := Atom{Type: "eq", Path: "/attributes/v", Operand: tc.operand}
			got, _ := EvaluateAtom(atom, view)
			if got.Outcome != tc.want {
				t.Fatalf("eq = %s (%s), want %s", got.Outcome, got.Reason, tc.want)
			}
		})
	}
}

// in matches a set candidate with the same membership equality.
func TestSetMembershipInPredicate(t *testing.T) {
	view := map[string]any{"attributes": map[string]any{"v": []any{"eu", "us"}}}
	atom := Atom{Type: "in", Path: "/attributes/v", Values: []any{
		[]any{"br"}, []any{"us", "eu"},
	}}
	if got, _ := EvaluateAtom(atom, view); got.Outcome != EvalTrue {
		t.Fatalf("in = %s (%s), want true", got.Outcome, got.Reason)
	}
	atom.Values = []any{[]any{"br"}}
	if got, _ := EvaluateAtom(atom, view); got.Outcome != EvalFalse {
		t.Fatalf("in = %s (%s), want false", got.Outcome, got.Reason)
	}
}

// A set has equality but no order: a bound comparison stays Indeterminate and
// says so instead of pretending the kinds differ. Founder decision 4 makes
// this explicit for bool too: equality only, ordering is Indeterminate.
func TestSetHasNoOrder(t *testing.T) {
	left := AttributeValue{Kind: ValueSet, Items: []AttributeValue{{Kind: ValueString, Str: "a"}}}
	right := AttributeValue{Kind: ValueSet, Items: []AttributeValue{{Kind: ValueString, Str: "b"}}}
	if _, result, ok := compareValues(left, right, EvalPolicy{}); ok || result.Outcome != EvalIndeterminate {
		t.Fatalf("set ordering: ok = %v outcome = %s, want indeterminate", ok, result.Outcome)
	}
	boolLeft := AttributeValue{Kind: ValueBool, Bool: false}
	boolRight := AttributeValue{Kind: ValueBool, Bool: true}
	if _, result, ok := compareValues(boolLeft, boolRight, EvalPolicy{}); ok || result.Outcome != EvalIndeterminate {
		t.Fatalf("bool ordering: ok = %v outcome = %s, want indeterminate", ok, result.Outcome)
	}
	// Equality still decides for both types.
	if equal, _, ok := equalValues(boolLeft, AttributeValue{Kind: ValueBool, Bool: true}, EvalPolicy{}); !ok || equal {
		t.Fatalf("bool equality: ok=%v equal=%v, want decided-unequal", ok, equal)
	}
}
