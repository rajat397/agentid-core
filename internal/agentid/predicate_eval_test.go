package agentid

import (
	"math/big"
	"strings"
	"testing"
	"time"
)

// truthView is the envelope every truth-table row resolves against. It holds
// one value per tagged kind (and the malformed shapes a parser must refuse).
func truthView() map[string]any {
	return map[string]any{
		"action": "support.ticket.resolve",
		"system": "zendesk",
		"attributes": map[string]any{
			"region":      "eu",
			"count":       5,
			"count_text":  "5",
			"amount":      500,
			"amount_text": "2000",
			"amount_usd":  map[string]any{"kind": "decimal", "unit": "USD", "value": "5.00"},
			"amount_eur":  map[string]any{"kind": "decimal", "unit": "EUR", "value": "5.00"},
			"flag":        true,
			"frac":        1.5,
			"naive_time":  "2026-12-24T12:00:00",
		},
		"time": "2026-12-24T12:00:00Z",
	}
}

// truthClass says whether a row is a well-formed input or a malformed one.
// The P3-R06 gate requires both per kind.
type truthClass string

const (
	wellFormed truthClass = "well-formed"
	malformed  truthClass = "malformed"
)

// truthRow is one table entry: an atom, the class of input it exercises and
// the one outcome the evaluator must return.
type truthRow struct {
	name  string
	class truthClass
	atom  Atom
	want  EvalOutcome
}

// predicateTruthTables is the normative truth table per registered predicate
// kind (P3-R06). Every row is exercised by TestPredicateTruthTableRows and the
// gate below fails when a registered kind has no table.
var predicateTruthTables = map[string][]truthRow{
	"eq": {
		{"string match", wellFormed, Atom{Type: "eq", Path: "/attributes/region", Value: "eu", Operand: "eu"}, EvalTrue},
		{"string mismatch", wellFormed, Atom{Type: "eq", Path: "/attributes/region", Value: "us", Operand: "us"}, EvalFalse},
		{"int operand matches int observation", wellFormed, Atom{Type: "eq", Path: "/attributes/count", Value: "5", Operand: 5}, EvalTrue},
		{"int observation against string operand", malformed, Atom{Type: "eq", Path: "/attributes/count", Value: "5", Operand: "5"}, EvalIndeterminate},
		{"missing attribute", malformed, Atom{Type: "eq", Path: "/attributes/absent", Value: "x", Operand: "x"}, EvalIndeterminate},
		{"float attribute", malformed, Atom{Type: "eq", Path: "/attributes/frac", Value: "1.5", Operand: 1.5}, EvalIndeterminate},
	},
	"in": {
		{"member", wellFormed, Atom{Type: "in", Path: "/attributes/region", Values: []any{"eu", "us"}}, EvalTrue},
		{"non-member", wellFormed, Atom{Type: "in", Path: "/attributes/region", Values: []any{"apac", "us"}}, EvalFalse},
		{"cross-kind candidate only", malformed, Atom{Type: "in", Path: "/attributes/count", Values: []any{"5"}}, EvalIndeterminate},
		{"a true match wins over a cross-kind candidate", wellFormed, Atom{Type: "in", Path: "/attributes/count", Values: []any{"5", 5}}, EvalTrue},
		{"missing attribute", malformed, Atom{Type: "in", Path: "/attributes/absent", Values: []any{"x"}}, EvalIndeterminate},
		{"empty values list", malformed, Atom{Type: "in", Path: "/attributes/region"}, EvalIndeterminate},
	},
	"max": {
		{"boundary satisfies", wellFormed, Atom{Type: "max", Path: "/attributes/amount", Value: "500"}, EvalTrue},
		{"over bound", wellFormed, Atom{Type: "max", Path: "/attributes/amount", Value: "499"}, EvalFalse},
		{"string never satisfies a numeric bound", malformed, Atom{Type: "max", Path: "/attributes/amount_text", Value: "3000"}, EvalIndeterminate},
		{"unit mismatch", malformed, Atom{Type: "max", Path: "/attributes/amount_eur", Value: "5.00", Unit: "USD"}, EvalIndeterminate},
		{"unit match", wellFormed, Atom{Type: "max", Path: "/attributes/amount_usd", Value: "5.00", Unit: "USD"}, EvalTrue},
		{"bool is not numeric", malformed, Atom{Type: "max", Path: "/attributes/flag", Value: "1"}, EvalIndeterminate},
		{"float attribute", malformed, Atom{Type: "max", Path: "/attributes/frac", Value: "2"}, EvalIndeterminate},
		{"malformed bound", malformed, Atom{Type: "max", Path: "/attributes/amount", Value: "not-a-number"}, EvalIndeterminate},
		{"missing attribute", malformed, Atom{Type: "max", Path: "/attributes/absent", Value: "1"}, EvalIndeterminate},
	},
	"min": {
		{"boundary satisfies", wellFormed, Atom{Type: "min", Path: "/attributes/amount", Value: "500"}, EvalTrue},
		{"below bound", wellFormed, Atom{Type: "min", Path: "/attributes/amount", Value: "501"}, EvalFalse},
		{"string never satisfies a numeric bound", malformed, Atom{Type: "min", Path: "/attributes/amount_text", Value: "1"}, EvalIndeterminate},
		{"missing attribute", malformed, Atom{Type: "min", Path: "/attributes/absent", Value: "1"}, EvalIndeterminate},
	},
	"window": {
		{"inside half-open", wellFormed, Atom{Type: "window", Path: "/time", Boundary: WindowHalfOpen, Start: "2026-12-24T00:00:00Z", End: "2026-12-25T00:00:00Z"}, EvalTrue},
		{"outside", wellFormed, Atom{Type: "window", Path: "/time", Boundary: WindowHalfOpen, Start: "2027-01-01T00:00:00Z", End: "2027-02-01T00:00:00Z"}, EvalFalse},
		{"from is inclusive", wellFormed, Atom{Type: "window", Path: "/time", Boundary: WindowHalfOpen, Start: "2026-12-24T12:00:00Z", End: "2026-12-24T13:00:00Z"}, EvalTrue},
		{"until is exclusive under half-open", wellFormed, Atom{Type: "window", Path: "/time", Boundary: WindowHalfOpen, Start: "2026-12-24T11:00:00Z", End: "2026-12-24T12:00:00Z"}, EvalFalse},
		{"closed includes until", wellFormed, Atom{Type: "window", Path: "/time", Boundary: WindowClosed, Start: "2026-12-24T11:00:00Z", End: "2026-12-24T12:00:00Z"}, EvalTrue},
		{"offset bounds normalize to UTC", wellFormed, Atom{Type: "window", Path: "/time", Boundary: WindowHalfOpen, Start: "2026-12-24T02:00:00+02:00", End: "2026-12-25T02:00:00+02:00"}, EvalTrue},
		{"undeclared convention", malformed, Atom{Type: "window", Path: "/time", Start: "2026-12-01T00:00:00Z", End: "2027-01-01T00:00:00Z"}, EvalIndeterminate},
		{"naive timestamp", malformed, Atom{Type: "window", Path: "/attributes/naive_time", Boundary: WindowHalfOpen, Start: "2026-12-01T00:00:00Z", End: "2027-01-01T00:00:00Z"}, EvalIndeterminate},
		{"malformed bound", malformed, Atom{Type: "window", Path: "/time", Boundary: WindowHalfOpen, Start: "yesterday", End: "2027-01-01T00:00:00Z"}, EvalIndeterminate},
		{"missing attribute", malformed, Atom{Type: "window", Path: "/attributes/absent", Boundary: WindowHalfOpen, Start: "2026-12-01T00:00:00Z", End: "2027-01-01T00:00:00Z"}, EvalIndeterminate},
	},
	"sum_max": {
		{"under the cap needs the ledger", wellFormed, Atom{Type: "sum_max", Path: "/attributes/amount", Max: "500", Key: "k"}, EvalIndeterminate},
		{"over the cap is false without any ledger", wellFormed, Atom{Type: "sum_max", Path: "/attributes/amount", Max: "400", Key: "k"}, EvalFalse},
		{"string never satisfies a numeric bound", malformed, Atom{Type: "sum_max", Path: "/attributes/amount_text", Max: "3000", Key: "k"}, EvalIndeterminate},
		{"missing attribute", malformed, Atom{Type: "sum_max", Path: "/attributes/absent", Max: "1", Key: "k"}, EvalIndeterminate},
	},
	"cosign_above": {
		{"below the threshold is true", wellFormed, Atom{Type: "cosign_above", Path: "/attributes/amount", Value: "500"}, EvalTrue},
		{"above the threshold needs approval", wellFormed, Atom{Type: "cosign_above", Path: "/attributes/amount", Value: "400"}, EvalIndeterminate},
		{"string never satisfies a numeric bound", malformed, Atom{Type: "cosign_above", Path: "/attributes/amount_text", Value: "100"}, EvalIndeterminate},
		{"missing attribute", malformed, Atom{Type: "cosign_above", Path: "/attributes/absent", Value: "1"}, EvalIndeterminate},
	},
}

// TestEveryRegisteredPredicateKindHasATruthTable is the P3-R06 build gate. It
// iterates the registry (never a hand-written kind list), so a new kind without
// a table, an evaluator, or the well-formed/malformed split fails the build.
func TestEveryRegisteredPredicateKindHasATruthTable(t *testing.T) {
	for kind := range predicateTypes {
		rows, ok := predicateTruthTables[kind]
		if !ok || len(rows) == 0 {
			t.Errorf("predicate kind %q is registered but has no truth table (P3-R06)", kind)
			continue
		}
		var well, bad int
		for _, row := range rows {
			switch row.class {
			case wellFormed:
				well++
			case malformed:
				bad++
			default:
				t.Errorf("%s/%s has no input class", kind, row.name)
			}
		}
		if well == 0 || bad == 0 {
			t.Errorf("predicate kind %q needs well-formed and malformed rows (have %d/%d)", kind, well, bad)
		}
		if _, ok := predicateEvaluators[kind]; !ok {
			t.Errorf("predicate kind %q is registered but has no evaluator", kind)
		}
	}
	for kind := range predicateTruthTables {
		if !predicateTypes[kind] {
			t.Errorf("truth table for unregistered predicate kind %q", kind)
		}
	}
}

// TestPredicateTruthTableRows exercises every row of every table, so a row
// cannot exist without a test that runs it.
func TestPredicateTruthTableRows(t *testing.T) {
	for kind, rows := range predicateTruthTables {
		for _, row := range rows {
			t.Run(kind+"/"+row.name, func(t *testing.T) {
				got, _ := EvaluateAtom(row.atom, truthView())
				if got.Outcome != row.want {
					t.Fatalf("outcome = %s (%s), want %s", got.Outcome, got.Reason, row.want)
				}
			})
		}
	}
}

// TestUnregisteredPredicateKindIsIndeterminate pins that an unknown kind is
// never the default-true branch.
func TestUnregisteredPredicateKindIsIndeterminate(t *testing.T) {
	got, _ := EvaluateAtom(Atom{Type: "regex", Path: "/attributes/region"}, truthView())
	if got.Outcome != EvalIndeterminate {
		t.Fatalf("unregistered kind = %s, want indeterminate", got.Outcome)
	}
}

// TestCrossKindComparisonIsIndeterminate is P3-R03: no implicit conversion.
func TestCrossKindComparisonIsIndeterminate(t *testing.T) {
	cases := []struct {
		name      string
		atom      Atom
		attribute any
	}{
		{"string against numeric bound", Atom{Type: "max", Path: "/attributes/v", Value: "10"}, "5"},
		{"bool against numeric bound", Atom{Type: "max", Path: "/attributes/v", Value: "10"}, true},
		{"int against string equality", Atom{Type: "eq", Path: "/attributes/v", Value: "5", Operand: "5"}, 5},
		{"int against string set", Atom{Type: "in", Path: "/attributes/v", Values: []any{"5"}}, 5},
		{"set against numeric bound", Atom{Type: "max", Path: "/attributes/v", Value: "10"}, []any{5}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			view := map[string]any{"attributes": map[string]any{"v": tc.attribute}}
			got, _ := EvaluateAtom(tc.atom, view)
			if got.Outcome != EvalIndeterminate {
				t.Fatalf("outcome = %s, want indeterminate", got.Outcome)
			}
		})
	}
}

// TestStringNeverSatisfiesNumericBound is the R03 negative control for every
// numeric kind: "2000" is a string, never a cap.
func TestStringNeverSatisfiesNumericBound(t *testing.T) {
	atoms := []Atom{
		{Type: "max", Path: "/attributes/v", Value: "3000"},
		{Type: "min", Path: "/attributes/v", Value: "1"},
		{Type: "sum_max", Path: "/attributes/v", Max: "3000", Key: "k"},
		{Type: "cosign_above", Path: "/attributes/v", Value: "1"},
	}
	for _, atom := range atoms {
		view := map[string]any{"attributes": map[string]any{"v": "2000"}}
		got, _ := EvaluateAtom(atom, view)
		if got.Outcome == EvalTrue {
			t.Errorf("%s accepted the string %q as a number", atom.Type, "2000")
		}
		if got.Outcome != EvalIndeterminate {
			t.Errorf("%s/%q = %s, want indeterminate", atom.Type, "2000", got.Outcome)
		}
	}
}

// TestUnitMismatchIsIndeterminate is the R03 unit rule: a value with unit X
// never compares to unit Y, and a unit-bearing bound never compares to a
// unitless value.
func TestUnitMismatchIsIndeterminate(t *testing.T) {
	view := map[string]any{"attributes": map[string]any{
		"eur":  map[string]any{"kind": "decimal", "unit": "EUR", "value": "5.00"},
		"bare": 5,
	}}
	cases := []struct {
		name string
		atom Atom
	}{
		{"USD bound against EUR value", Atom{Type: "max", Path: "/attributes/eur", Value: "5.00", Unit: "USD"}},
		{"USD bound against unitless value", Atom{Type: "max", Path: "/attributes/bare", Value: "5.00", Unit: "USD"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := EvaluateAtom(tc.atom, view)
			if got.Outcome != EvalIndeterminate || !strings.Contains(got.Reason, "unit") {
				t.Fatalf("outcome = %s (%s), want indeterminate naming the unit", got.Outcome, got.Reason)
			}
		})
	}
}

// TestCombinePredicatesDenyOverrides is P3-R02 exactly: any False denies, else
// any Indeterminate denies, else all True allows, an empty set is a defect.
func TestCombinePredicatesDenyOverrides(t *testing.T) {
	pass := evalTrue()
	fail := evalFalse("max exceeded")
	unknown := evalIndeterminate("unit mismatch")
	cases := []struct {
		name  string
		input []EvalResult
		want  EvalOutcome
	}{
		{"all true allows", []EvalResult{pass, pass}, EvalTrue},
		{"false with true denies", []EvalResult{pass, fail}, EvalFalse},
		{"false with indeterminate denies", []EvalResult{fail, unknown}, EvalFalse},
		{"indeterminate before false still denies", []EvalResult{unknown, fail}, EvalFalse},
		{"indeterminate with true denies", []EvalResult{pass, unknown}, EvalIndeterminate},
		{"indeterminate before true denies", []EvalResult{unknown, pass}, EvalIndeterminate},
		{"empty set is a defect that denies", nil, EvalIndeterminate},
		{"unknown outcome denies", []EvalResult{{Outcome: EvalOutcome("maybe")}}, EvalIndeterminate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CombinePredicates(tc.input...); got.Outcome != tc.want {
				t.Fatalf("outcome = %s, want %s", got.Outcome, tc.want)
			}
		})
	}
	if got := CombinePredicates(); !strings.Contains(got.Reason, "defect") {
		t.Fatalf("empty-set reason %q does not name the defect", got.Reason)
	}
}

// TestAttributeValueUnionKinds pins the tagged union's explicit parsing: one
// kind per value, strict spellings, no guessing.
func TestAttributeValueUnionKinds(t *testing.T) {
	cases := []struct {
		name  string
		input any
		kind  ValueKind
	}{
		{"string", "eu", ValueString},
		{"bool", true, ValueBool},
		{"go int", 5, ValueInt},
		{"integral json number", jsonNumberSpelling("500"), ValueInt},
		{"fractional json number", jsonNumberSpelling("1.5"), ValueDecimal},
		{"exponent json number", jsonNumberSpelling("1e3"), ValueDecimal},
		{"set", []any{"eu", 5}, ValueSet},
		{"tagged decimal", map[string]any{"kind": "decimal", "unit": "USD", "value": "5.00"}, ValueDecimal},
		{"tagged time", map[string]any{"kind": "time", "value": "2026-12-24T12:00:00+02:00"}, ValueTime},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AttributeValueOf(tc.input)
			if err != nil {
				t.Fatalf("refused a well-formed value: %v", err)
			}
			if got.Kind != tc.kind {
				t.Fatalf("kind = %s, want %s", got.Kind, tc.kind)
			}
		})
	}

	bad := []struct {
		name  string
		input any
	}{
		{"go float", 1.5},
		{"nil", nil},
		{"bare object", map[string]any{"x": 1}},
		{"int operand with an exponent spelling", map[string]any{"kind": "int", "value": "1e3"}},
		{"int operand with a fraction", map[string]any{"kind": "int", "value": "1.5"}},
		{"NaN decimal", map[string]any{"kind": "decimal", "value": "NaN"}},
		{"Infinity decimal", map[string]any{"kind": "decimal", "value": "Infinity"}},
		{"unknown kind", map[string]any{"kind": "money", "value": "5"}},
		{"unit on a bool", map[string]any{"kind": "bool", "unit": "USD", "value": true}},
		{"naive tagged time", map[string]any{"kind": "time", "value": "2026-12-24T12:00:00"}},
		{"set with a bad member", []any{1.5}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := AttributeValueOf(tc.input); err == nil {
				t.Fatal("malformed value was accepted")
			}
		})
	}
}

// jsonNumberSpelling builds a decoded-JSON number without importing encoding/json.
type numberSpelling string

func (n numberSpelling) String() string { return string(n) }

func jsonNumberSpelling(text string) numberSpelling { return numberSpelling(text) }

// TestLargeIntegerBeyondFloat64Precision is the exactness control: 2^53+1 is
// the smallest integer a float64 cannot tell from 2^53. It must survive the
// parse and decide the bound exactly.
func TestLargeIntegerBeyondFloat64Precision(t *testing.T) {
	const (
		twoTo53   = "9007199254740992"
		twoTo53p1 = "9007199254740993"
	)
	view := map[string]any{"attributes": map[string]any{
		"amount": jsonNumberSpelling(twoTo53p1),
	}}
	value, err := AttributeValueOf(jsonNumberSpelling(twoTo53p1))
	if err != nil {
		t.Fatalf("refused an exact integer: %v", err)
	}
	want, _ := new(big.Int).SetString(twoTo53p1, 10)
	if value.Num.Cmp(new(big.Rat).SetInt(want)) != 0 {
		t.Fatalf("parsed %s, want exactly %s", value.Num.RatString(), twoTo53p1)
	}
	// A float64 would round 2^53+1 to 2^53 and accept the smaller bound.
	if got, _ := EvaluateAtom(Atom{Type: "max", Path: "/attributes/amount", Value: twoTo53}, view); got.Outcome != EvalFalse {
		t.Fatalf("max %s over %s = %s, want false (no rounding)", twoTo53, twoTo53p1, got.Outcome)
	}
	if got, _ := EvaluateAtom(Atom{Type: "max", Path: "/attributes/amount", Value: twoTo53p1}, view); got.Outcome != EvalTrue {
		t.Fatalf("max %s over %s = %s, want true", twoTo53p1, twoTo53p1, got.Outcome)
	}
}

// TestDecimalArithmeticIsExact: 0.1 + 0.2 is exactly 0.3 in the rational model,
// and a float64 that is not exact is refused rather than rounded.
func TestDecimalArithmeticIsExact(t *testing.T) {
	tenth, err := parseNumberText("0.1")
	if err != nil {
		t.Fatal(err)
	}
	fifth, err := parseNumberText("0.2")
	if err != nil {
		t.Fatal(err)
	}
	three, err := parseNumberText("0.3")
	if err != nil {
		t.Fatal(err)
	}
	if sum := new(big.Rat).Add(tenth.Num, fifth.Num); sum.Cmp(three.Num) != 0 {
		t.Fatalf("0.1 + 0.2 = %s, want exactly 0.3", sum.RatString())
	}

	view := map[string]any{"attributes": map[string]any{"amount": jsonNumberSpelling("0.30")}}
	if got, _ := EvaluateAtom(Atom{Type: "max", Path: "/attributes/amount", Value: "0.3"}, view); got.Outcome != EvalTrue {
		t.Fatalf("max 0.3 over 0.30 = %s, want true", got.Outcome)
	}
	view["attributes"].(map[string]any)["amount"] = jsonNumberSpelling("0.30000000000000004")
	if got, _ := EvaluateAtom(Atom{Type: "max", Path: "/attributes/amount", Value: "0.3"}, view); got.Outcome != EvalFalse {
		t.Fatalf("max 0.3 over 0.30000000000000004 = %s, want false", got.Outcome)
	}
	// The float64 sum never enters the evaluator: it is refused, not rounded.
	view["attributes"].(map[string]any)["amount"] = 0.1 + 0.2
	if got, _ := EvaluateAtom(Atom{Type: "max", Path: "/attributes/amount", Value: "0.3"}, view); got.Outcome != EvalIndeterminate {
		t.Fatalf("float64 amount = %s, want indeterminate", got.Outcome)
	}
}

// TestMoneyIsMinorUnitsWithCurrency is the R04 money rule: a money unit is an
// explicit "<CUR>-minor", the payload must be whole minor units, and different
// currencies never compare.
func TestMoneyIsMinorUnitsWithCurrency(t *testing.T) {
	view := map[string]any{"attributes": map[string]any{
		"usd":     map[string]any{"kind": "int", "unit": "USD-minor", "value": "10000"},
		"eur":     map[string]any{"kind": "int", "unit": "EUR-minor", "value": "10000"},
		"partial": map[string]any{"kind": "decimal", "unit": "USD-minor", "value": "0.5"},
	}}
	cases := []struct {
		name string
		atom Atom
		want EvalOutcome
	}{
		{"under bound", Atom{Type: "max", Path: "/attributes/usd", Value: "20000", Unit: "USD-minor"}, EvalTrue},
		{"over bound", Atom{Type: "max", Path: "/attributes/usd", Value: "9999", Unit: "USD-minor"}, EvalFalse},
		{"currency mismatch", Atom{Type: "max", Path: "/attributes/eur", Value: "20000", Unit: "USD-minor"}, EvalIndeterminate},
		{"unitless bound against money", Atom{Type: "max", Path: "/attributes/usd", Value: "20000"}, EvalIndeterminate},
		{"fractional minor unit is not representable", Atom{Type: "max", Path: "/attributes/partial", Value: "1", Unit: "USD-minor"}, EvalIndeterminate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := EvaluateAtom(tc.atom, view); got.Outcome != tc.want {
				t.Fatalf("outcome = %s (%s), want %s", got.Outcome, got.Reason, tc.want)
			}
		})
	}
}

// TestTimeTotalOrderIsUTCWithSkewPolicy is R04 for time: offsets normalize to
// UTC, a difference inside the declared skew compares equal, and a naive time
// is Indeterminate.
func TestTimeTotalOrderIsUTCWithSkewPolicy(t *testing.T) {
	policy := EvalPolicy{MaxClockSkew: 30 * time.Second}
	utc := AttributeValue{Kind: ValueTime, Str: "2026-12-24T12:00:00Z"}
	offset := AttributeValue{Kind: ValueTime, Str: "2026-12-24T14:00:20+02:00"} // 12:00:20Z
	order, _, ok := compareValues(utc, offset, policy)
	if !ok || order != 0 {
		t.Fatalf("within skew: order = %d ok = %v, want equal", order, ok)
	}
	later := AttributeValue{Kind: ValueTime, Str: "2026-12-24T12:00:40Z"}
	order, _, ok = compareValues(utc, later, policy)
	if !ok || order >= 0 {
		t.Fatalf("past skew: order = %d ok = %v, want before", order, ok)
	}
	naive := AttributeValue{Kind: ValueTime, Str: "2026-12-24T12:00:00"}
	if _, result, ok := compareValues(utc, naive, policy); ok || result.Outcome != EvalIndeterminate {
		t.Fatalf("naive time was compared: ok = %v outcome = %s", ok, result.Outcome)
	}

	// The window edges under the same skew: the from edge is inclusive within
	// the band, the half-open until edge never widens within it.
	window := Atom{Type: "window", Path: "/time", Boundary: WindowHalfOpen,
		Start: "2026-12-24T12:00:00Z", End: "2026-12-24T12:01:00Z"}
	nearStart := map[string]any{"time": "2026-12-24T11:59:50Z"}
	if got, _ := EvaluateAtomWithPolicy(window, nearStart, policy); got.Outcome != EvalTrue {
		t.Fatalf("within skew of from = %s, want true", got.Outcome)
	}
	nearEnd := map[string]any{"time": "2026-12-24T12:00:50Z"}
	if got, _ := EvaluateAtomWithPolicy(window, nearEnd, policy); got.Outcome != EvalFalse {
		t.Fatalf("within skew of until = %s, want false (half-open never widens)", got.Outcome)
	}
}
