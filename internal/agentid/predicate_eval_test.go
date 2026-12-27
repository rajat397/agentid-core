package agentid

import (
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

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

// combineRow is one P3-R02 combination vector: the input outcomes and the one
// combined outcome.
type combineRow struct {
	name   string
	inputs []EvalOutcome
	want   EvalOutcome
}

// malformedRow is one entry of the published malformed-input corpus. Stage
// "json" carries a raw document the strict decoder must refuse; stage
// "decimal" carries a decimal spelling the exact number parser must refuse.
type malformedRow struct {
	name     string
	document string
	input    string
	reject   string
}

// predicateVectors is the decoded P3-R10 section of the shared vector file:
// the envelope every row resolves against, the per-kind truth tables, the
// combination vectors and the malformed-input corpus.
type predicateVectors struct {
	view      map[string]any
	kinds     map[string][]truthRow
	combine   []combineRow
	malformed map[string][]malformedRow
}

// truthView is the envelope every truth-table row resolves against, read from
// the published vectors so the corpus and the tests cannot disagree.
func truthView(t *testing.T) map[string]any {
	t.Helper()
	return loadPredicateVectors(t).view
}

// loadPredicateVectors reads and shapes the P3-R10 section.
func loadPredicateVectors(t *testing.T) predicateVectors {
	t.Helper()
	root := loadVectors(t)
	section := AsMap(root["predicates"])
	if section == nil {
		t.Fatal("the vector file has no predicates section (P3-R10)")
	}
	if got := stringValue(section["schema"]); got != "agentid-predicates/v1" {
		t.Fatalf("predicate vector schema = %q, want agentid-predicates/v1", got)
	}
	out := predicateVectors{
		view:      AsMap(section["view"]),
		kinds:     map[string][]truthRow{},
		malformed: map[string][]malformedRow{},
	}
	if out.view == nil {
		t.Fatal("predicate vectors have no shared view")
	}
	for kind, rawRows := range AsMap(section["kinds"]) {
		for _, raw := range AsSlice(rawRows) {
			out.kinds[kind] = append(out.kinds[kind], truthRowFromVector(t, raw))
		}
	}
	for _, raw := range AsSlice(section["combine"]) {
		entry := AsMap(raw)
		row := combineRow{name: stringValue(entry["name"]), want: EvalOutcome(stringValue(entry["want"]))}
		for _, input := range AsSlice(entry["inputs"]) {
			row.inputs = append(row.inputs, EvalOutcome(stringValue(input)))
		}
		out.combine = append(out.combine, row)
	}
	for _, raw := range AsSlice(section["malformed_inputs"]) {
		entry := AsMap(raw)
		stage := stringValue(entry["stage"])
		out.malformed[stage] = append(out.malformed[stage], malformedRow{
			name:     stringValue(entry["name"]),
			document: stringValue(entry["document"]),
			input:    stringValue(entry["input"]),
			reject:   stringValue(entry["reject"]),
		})
	}
	return out
}

// truthRowFromVector shapes one published row into the Go table entry.
func truthRowFromVector(t *testing.T, raw any) truthRow {
	t.Helper()
	entry := AsMap(raw)
	atomRaw := AsMap(entry["atom"])
	if atomRaw == nil {
		t.Fatalf("vector row %q has no atom", entry["name"])
	}
	atom := Atom{
		Type:     stringField(atomRaw, "type"),
		Path:     stringField(atomRaw, "path"),
		Value:    stringField(atomRaw, "value"),
		Operand:  atomRaw["operand"],
		Max:      stringField(atomRaw, "max"),
		Key:      stringField(atomRaw, "key"),
		Start:    stringField(atomRaw, "start"),
		End:      stringField(atomRaw, "end"),
		Boundary: stringField(atomRaw, "boundary"),
		Unit:     stringField(atomRaw, "unit"),
	}
	if values, ok := atomRaw["values"].([]any); ok {
		atom.Values = values
	}
	if seconds, present := atomRaw["period_seconds"]; present {
		n, err := ExactInt(seconds)
		if err != nil {
			t.Fatalf("vector row %q period_seconds: %v", entry["name"], err)
		}
		atom.PeriodSeconds = n
	}
	return truthRow{
		name:  stringValue(entry["name"]),
		class: truthClass(stringValue(entry["class"])),
		atom:  atom,
		want:  EvalOutcome(stringValue(entry["want"])),
	}
}

// predicateTruthTableProblems returns every P3-R06 violation in tables: a
// registered kind without a table, a table without both input classes, a kind
// without an evaluator, or a table for an unregistered kind.
func predicateTruthTableProblems(tables map[string][]truthRow) []string {
	var problems []string
	for kind := range predicateTypes {
		rows, ok := tables[kind]
		if !ok || len(rows) == 0 {
			problems = append(problems, fmt.Sprintf("predicate kind %q is registered but has no truth table (P3-R06)", kind))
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
				problems = append(problems, fmt.Sprintf("%s/%s has no input class", kind, row.name))
			}
		}
		if well == 0 || bad == 0 {
			problems = append(problems, fmt.Sprintf("predicate kind %q needs well-formed and malformed rows (have %d/%d)", kind, well, bad))
		}
		if _, ok := predicateEvaluators[kind]; !ok {
			problems = append(problems, fmt.Sprintf("predicate kind %q is registered but has no evaluator", kind))
		}
	}
	for kind := range tables {
		if !predicateTypes[kind] {
			problems = append(problems, fmt.Sprintf("truth table for unregistered predicate kind %q", kind))
		}
	}
	return problems
}

// predicateVectorRowCounts pins how many rows each kind publishes. The vector
// file is the only source of rows, so without a pin deleting a row would only
// delete a subtest; with it a deletion fails a test and an addition is an
// explicit update alongside the normative table change.
var predicateVectorRowCounts = map[string]int{
	"eq": 9, "in": 7, "max": 11, "min": 6, "window": 10, "sum_max": 4, "cosign_above": 4, "require_approval": 3,
}

// predicateVectorCorpusCounts pins the combination vectors and each corpus
// stage for the same reason.
var predicateVectorCorpusCounts = map[string]int{"combine": 8, "json": 9, "decimal": 7}

// TestEveryRegisteredPredicateKindHasATruthTable is the P3-R06 build gate over
// the published vectors. It iterates the registry (never a hand-written kind
// list), so a new kind without a table, an evaluator, or the well-formed/
// malformed split fails the build; and it checks itself against mutated
// tables so the gate cannot pass silently.
func TestEveryRegisteredPredicateKindHasATruthTable(t *testing.T) {
	tables := loadPredicateVectors(t).kinds
	for _, problem := range predicateTruthTableProblems(tables) {
		t.Error(problem)
	}

	mutated := map[string][]truthRow{}
	for kind, rows := range tables {
		mutated[kind] = rows
	}
	delete(mutated, "window")
	mutated["eq"] = []truthRow{{name: "only well formed", class: wellFormed, atom: Atom{Type: "eq"}, want: EvalTrue}}
	mutated["regex"] = []truthRow{
		{name: "well formed", class: wellFormed, atom: Atom{Type: "regex"}, want: EvalTrue},
		{name: "malformed", class: malformed, atom: Atom{Type: "regex"}, want: EvalIndeterminate},
	}
	problems := strings.Join(predicateTruthTableProblems(mutated), "\n")
	for _, want := range []string{`"window"`, "needs well-formed and malformed", `"regex"`} {
		if !strings.Contains(problems, want) {
			t.Errorf("mutated tables: the gate did not report %q in:\n%s", want, problems)
		}
	}
}

// TestPredicateVectorRowCountsArePinned makes a deleted vector row a failure.
func TestPredicateVectorRowCountsArePinned(t *testing.T) {
	vectors := loadPredicateVectors(t)
	for kind, want := range predicateVectorRowCounts {
		if got := len(vectors.kinds[kind]); got != want {
			t.Errorf("%s: %d vector rows, want %d (update the pin only with a normative table change)", kind, got, want)
		}
	}
	if len(vectors.kinds) != len(predicateVectorRowCounts) {
		t.Errorf("vector file has %d kinds, want %d", len(vectors.kinds), len(predicateVectorRowCounts))
	}
	if got := len(vectors.combine); got != predicateVectorCorpusCounts["combine"] {
		t.Errorf("combine: %d vectors, want %d", got, predicateVectorCorpusCounts["combine"])
	}
	for stage, want := range predicateVectorCorpusCounts {
		if stage == "combine" {
			continue
		}
		if got := len(vectors.malformed[stage]); got != want {
			t.Errorf("%s corpus: %d rows, want %d", stage, got, want)
		}
	}
}

// TestPredicateTruthTableRows exercises every published row, so a row cannot
// exist without a test that runs it.
func TestPredicateTruthTableRows(t *testing.T) {
	vectors := loadPredicateVectors(t)
	for kind, rows := range vectors.kinds {
		for _, row := range rows {
			t.Run(kind+"/"+row.name, func(t *testing.T) {
				got, _ := EvaluateAtom(row.atom, vectors.view)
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
	got, _ := EvaluateAtom(Atom{Type: "regex", Path: "/attributes/region"}, truthView(t))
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
// The vectors are the published ones (P3-R10).
func TestCombinePredicatesDenyOverrides(t *testing.T) {
	for _, row := range loadPredicateVectors(t).combine {
		t.Run(row.name, func(t *testing.T) {
			inputs := make([]EvalResult, len(row.inputs))
			for i, outcome := range row.inputs {
				inputs[i] = EvalResult{Outcome: outcome}
			}
			if got := CombinePredicates(inputs...); got.Outcome != row.want {
				t.Fatalf("outcome = %s, want %s", got.Outcome, row.want)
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
