package agentid

import (
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// This file is the typed predicate evaluator (ideal-state P3). Evaluation is
// total over a tagged value union: every registered kind returns exactly one
// of True, False or Indeterminate for every input, including malformed ones.
// There is no implicit conversion between kinds and no default-True branch.

// EvalOutcome is the three-valued result of one predicate evaluation (P3 §3).
type EvalOutcome string

const (
	EvalFalse         EvalOutcome = "false"
	EvalTrue          EvalOutcome = "true"
	EvalIndeterminate EvalOutcome = "indeterminate"
)

// EvalResult is one predicate's outcome plus the reason when it is not True.
type EvalResult struct {
	Outcome EvalOutcome
	Reason  string
	// Code names the machine-readable cause of a non-True outcome, so the
	// decision path can refine exactly the outcomes that external evidence
	// (the budget ledger, an approval) settles - and deny every other one.
	Code string
}

// Eval codes for the outcomes external evidence can refine.
const (
	EvalCodeApprovalRequired = "approval_required"
	EvalCodeBudgetRequired   = "budget_required"
)

// EvalPolicy is the declared policy the typed evaluator needs (P3-R04/R09).
type EvalPolicy struct {
	// MaxClockSkew is the declared tolerance between two clocks. Two
	// timestamps within it order equal; a window's from edge is inclusive
	// within it and its until edge keeps the declared boundary within it.
	MaxClockSkew time.Duration
}

// Window boundary conventions (P3-R09). The convention is declared by the
// predicate; a window that declares neither is Indeterminate (PR-E009).
const (
	WindowHalfOpen = "half_open" // [from, until)
	WindowClosed   = "closed"    // [from, until]
)

func evalTrue() EvalResult { return EvalResult{Outcome: EvalTrue} }

func evalFalse(reason string) EvalResult {
	return EvalResult{Outcome: EvalFalse, Reason: reason}
}

func evalIndeterminate(reason string) EvalResult {
	return EvalResult{Outcome: EvalIndeterminate, Reason: reason}
}

// CombinePredicates is the P3-R02 combination rule: deny-overrides over
// three-valued logic. Any False denies; else any Indeterminate denies; else
// all True allows. An outcome outside the union denies too. An empty set is a
// defect (the permission match is always an element), and it denies: there is
// no boolean default.
func CombinePredicates(results ...EvalResult) EvalResult {
	if len(results) == 0 {
		return evalIndeterminate("PR-E001 defect: an empty predicate set has no boolean default")
	}
	deny := evalTrue()
	for _, result := range results {
		switch result.Outcome {
		case EvalFalse:
			return result
		case EvalIndeterminate:
			if deny.Outcome == EvalTrue {
				deny = result
			}
		case EvalTrue:
			// no contribution
		default:
			if deny.Outcome == EvalTrue {
				deny = evalIndeterminate(fmt.Sprintf(
					"PR-E001 unknown predicate outcome %q", result.Outcome))
			}
		}
	}
	return deny
}

// ValueKind is the tag of the P3 tagged value union.
type ValueKind string

const (
	ValueString  ValueKind = "string"
	ValueInt     ValueKind = "int"
	ValueDecimal ValueKind = "decimal"
	ValueBool    ValueKind = "bool"
	ValueTime    ValueKind = "time"
	ValueSet     ValueKind = "set"
)

// AttributeValue is the P3 tagged union: Kind selects exactly one payload.
// Unit is carried by the numeric kinds only.
type AttributeValue struct {
	Kind  ValueKind
	Unit  string
	Str   string
	Num   *big.Rat
	Bool  bool
	Items []AttributeValue
}

// jsonDecimalPattern is the JSON number grammar. Text outside it is never
// parsed loosely into a number.
var jsonDecimalPattern = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// parseNumberText parses one exact JSON number spelling. NaN, Infinity and
// non-JSON spellings are refused, never approximated (PR-E001/PR-E003).
func parseNumberText(text string) (AttributeValue, error) {
	trimmed := strings.TrimSpace(text)
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "nan") || strings.Contains(lower, "inf") {
		return AttributeValue{}, fmt.Errorf("PR-E003: non-finite number %q", text)
	}
	if !jsonDecimalPattern.MatchString(trimmed) {
		return AttributeValue{}, fmt.Errorf("PR-E001: %q is not an exact JSON number", text)
	}
	// Bounded before Rat construction: exponent/digit caps prevent
	// agent-triggered allocation attacks on every numeric path (EN-E001).
	if err := validateNumberBound(trimmed); err != nil {
		return AttributeValue{}, err
	}
	rational, ok := new(big.Rat).SetString(trimmed)
	if !ok {
		return AttributeValue{}, fmt.Errorf("PR-E001: %q is not an exact decimal", text)
	}
	// Negative zero is not an exact decimal spelling: it equals zero while its
	// bytes differ, so a signed artifact would carry an unobservable sign.
	// (Canonical JSON numbers still converge -0 -> 0 at canon.go; the typed
	// decimal path keeps the stricter rejection.)
	if rational.Sign() == 0 && strings.HasPrefix(trimmed, "-") {
		return AttributeValue{}, fmt.Errorf("PR-E001: %q is a negative zero spelling", text)
	}
	kind := ValueInt
	if strings.ContainsAny(trimmed, ".eE") {
		kind = ValueDecimal
	}
	return AttributeValue{Kind: kind, Num: rational}, nil
}

// AttributeValueOf converts one decoded envelope value into the tagged union.
// The kind comes from the value's exact representation, never from parsing a
// string as something else. A Go float is refused: a signed artifact only
// carries exact numbers.
func AttributeValueOf(value any) (AttributeValue, error) {
	switch v := value.(type) {
	case string:
		return AttributeValue{Kind: ValueString, Str: v}, nil
	case bool:
		return AttributeValue{Kind: ValueBool, Bool: v}, nil
	case int:
		return AttributeValue{Kind: ValueInt, Num: new(big.Rat).SetInt64(int64(v))}, nil
	case int64:
		return AttributeValue{Kind: ValueInt, Num: new(big.Rat).SetInt64(v)}, nil
	case jsonNumber:
		return parseNumberText(v.String())
	case []any:
		items := make([]AttributeValue, 0, len(v))
		for i, item := range v {
			converted, err := AttributeValueOf(item)
			if err != nil {
				return AttributeValue{}, fmt.Errorf("set[%d]: %v", i, err)
			}
			items = append(items, converted)
		}
		return AttributeValue{Kind: ValueSet, Items: items}, nil
	case map[string]any:
		return taggedAttributeValue(v)
	case nil:
		return AttributeValue{}, fmt.Errorf("PR-E008: missing value")
	default:
		return AttributeValue{}, fmt.Errorf("PR-E003: %T is not a tagged attribute value", value)
	}
}

// typedObserved converts one resolved envelope value. A malformed value is
// Indeterminate, never a default: the bool is false on failure.
func typedObserved(observed any) (AttributeValue, EvalResult, bool) {
	value, err := AttributeValueOf(observed)
	if err != nil {
		return AttributeValue{}, evalIndeterminate(err.Error()), false
	}
	return value, EvalResult{}, true
}

// taggedAttributeValue reads the explicit JSON form of the union:
// {"kind": <enum>, "unit": <string?>, "value": <payload>}.
func taggedAttributeValue(m map[string]any) (AttributeValue, error) {
	kindText, ok := m["kind"].(string)
	if !ok {
		return AttributeValue{}, fmt.Errorf("PR-E001: an object is not an attribute value without a kind tag")
	}
	unit, _ := m["unit"].(string)
	raw, hasValue := m["value"]
	if !hasValue {
		return AttributeValue{}, fmt.Errorf("PR-E001: tagged %s value has no value", kindText)
	}
	value := AttributeValue{Kind: ValueKind(kindText), Unit: unit}
	unitForbidden := func() error {
		return fmt.Errorf("PR-E001: unit is not allowed on a %s value", kindText)
	}
	switch value.Kind {
	case ValueString:
		text, ok := raw.(string)
		if !ok {
			return AttributeValue{}, fmt.Errorf("PR-E001: tagged string needs a string value")
		}
		if unit != "" {
			return AttributeValue{}, unitForbidden()
		}
		value.Str = text
	case ValueBool:
		boolean, ok := raw.(bool)
		if !ok {
			return AttributeValue{}, fmt.Errorf("PR-E001: tagged bool needs a boolean value")
		}
		if unit != "" {
			return AttributeValue{}, unitForbidden()
		}
		value.Bool = boolean
	case ValueInt, ValueDecimal:
		text, ok := raw.(string)
		if !ok {
			number, isNumber := raw.(jsonNumber)
			if !isNumber {
				return AttributeValue{}, fmt.Errorf("PR-E001: tagged %s needs a numeric string", kindText)
			}
			text = number.String()
		}
		parsed, err := parseNumberText(text)
		if err != nil {
			return AttributeValue{}, err
		}
		if value.Kind == ValueInt && parsed.Kind != ValueInt {
			return AttributeValue{}, fmt.Errorf("PR-E001: %q is not an int spelling", text)
		}
		value.Num = parsed.Num
	case ValueTime:
		text, ok := raw.(string)
		if !ok {
			return AttributeValue{}, fmt.Errorf("PR-E001: tagged time needs a string value")
		}
		if unit != "" {
			return AttributeValue{}, unitForbidden()
		}
		parsed, err := time.Parse(time.RFC3339, text)
		if err != nil {
			return AttributeValue{}, fmt.Errorf("PR-E001: naive or malformed time %q", text)
		}
		value.Str = parsed.UTC().Format(time.RFC3339)
	case ValueSet:
		items, ok := raw.([]any)
		if !ok {
			return AttributeValue{}, fmt.Errorf("PR-E001: tagged set needs a list value")
		}
		if unit != "" {
			return AttributeValue{}, unitForbidden()
		}
		converted, err := AttributeValueOf(items)
		if err != nil {
			return AttributeValue{}, err
		}
		value.Items = converted.Items
	default:
		return AttributeValue{}, fmt.Errorf("PR-E001: unknown attribute kind %q", kindText)
	}
	return value, nil
}

func isNumericKind(kind ValueKind) bool { return kind == ValueInt || kind == ValueDecimal }

// compareValues is the order per type (P3-R04, founder decision 4): the
// ordered types are int/decimal (exact rational order; money in whole minor
// units of one explicit currency), time (UTC, declared skew) and string
// (lexical). `set` and `bool` are equality-only: an ordering comparison
// against them is Indeterminate, never an invented order. Any other pair is a
// cross-kind comparison, which is Indeterminate (P3-R03 / PR-E004). Units must
// agree exactly, including unitless versus unit-bearing.
func compareValues(left, right AttributeValue, policy EvalPolicy) (int, EvalResult, bool) {
	if isNumericKind(left.Kind) && isNumericKind(right.Kind) {
		if left.Unit != right.Unit {
			return 0, evalIndeterminate(fmt.Sprintf(
				"PR-E004 unit mismatch: %q vs %q", left.Unit, right.Unit)), false
		}
		if isMoneyUnit(left.Unit) {
			leftMinor, err := moneyMinorUnits(left)
			if err != nil {
				return 0, evalIndeterminate(err.Error()), false
			}
			rightMinor, err := moneyMinorUnits(right)
			if err != nil {
				return 0, evalIndeterminate(err.Error()), false
			}
			return leftMinor.Cmp(rightMinor), EvalResult{}, true
		}
		return left.Num.Cmp(right.Num), EvalResult{}, true
	}
	if left.Kind == ValueTime && right.Kind == ValueTime {
		return compareTimeText(left.Str, right.Str, policy)
	}
	if left.Kind == ValueString && right.Kind == ValueString {
		return strings.Compare(left.Str, right.Str), EvalResult{}, true
	}
	if left.Kind == right.Kind {
		// bool and set have equality (equalValues) but no order: a bound
		// comparison over them is Indeterminate, not a cross-kind claim.
		return 0, evalIndeterminate(fmt.Sprintf(
			"PR-E004 %s values have no order (equality only)", left.Kind)), false
	}
	return 0, evalIndeterminate(fmt.Sprintf(
		"PR-E004 cross-kind comparison: %s vs %s", left.Kind, right.Kind)), false
}

// equalValues is typed equality. Kinds never convert into each other; time
// equality uses the same skew-banded order as comparison.
func equalValues(left, right AttributeValue, policy EvalPolicy) (bool, EvalResult, bool) {
	if left.Kind == ValueBool && right.Kind == ValueBool {
		return left.Bool == right.Bool, EvalResult{}, true
	}
	if left.Kind == ValueSet && right.Kind == ValueSet {
		return equalSets(left.Items, right.Items, policy)
	}
	order, result, ok := compareValues(left, right, policy)
	if !ok {
		return false, result, false
	}
	return order == 0, EvalResult{}, true
}

// equalSets is set equality (P3-R04): the members decide, never the order and
// never a duplicate count. Every member of one set must have an equal member
// in the other, in both directions. A member that matches nothing but has an
// incomparable counterpart is Indeterminate - inequality is never asserted
// from a comparison that could not decide.
func equalSets(left, right []AttributeValue, policy EvalPolicy) (bool, EvalResult, bool) {
	hasMember := func(items []AttributeValue, want AttributeValue) (bool, *EvalResult) {
		var unknown *EvalResult
		for _, item := range items {
			equal, result, ok := equalValues(want, item, policy)
			if !ok {
				if unknown == nil {
					held := result
					unknown = &held
				}
				continue
			}
			if equal {
				return true, nil
			}
		}
		return false, unknown
	}
	for _, pair := range [][2][]AttributeValue{{left, right}, {right, left}} {
		for _, want := range pair[0] {
			found, unknown := hasMember(pair[1], want)
			if found {
				continue
			}
			if unknown != nil {
				return false, *unknown, false
			}
			return false, EvalResult{}, true
		}
	}
	return true, EvalResult{}, true
}

// isMoneyUnit reports whether a numeric unit is an explicit currency minor
// unit ("<ISO-4217>-minor"). Money is never a bare number: the currency is
// part of the unit.
func isMoneyUnit(unit string) bool {
	currency, ok := strings.CutSuffix(unit, "-minor")
	return ok && len(currency) == 3 && currency == strings.ToUpper(currency)
}

// moneyMinorUnits reads a money value as a whole number of minor units. A
// fraction of a minor unit cannot be represented exactly and is refused, never
// rounded (P3-R04 / PR-E005).
func moneyMinorUnits(value AttributeValue) (*big.Int, error) {
	if !value.Num.IsInt() {
		return nil, fmt.Errorf(
			"PR-E005: %s %s is not a whole minor unit and cannot be represented exactly",
			value.Num.RatString(), value.Unit)
	}
	return new(big.Int).Set(value.Num.Num()), nil
}

// parseTimeText parses one time in the union's domain: RFC 3339 with an
// explicit zone, normalized to UTC. A naive time has no zone and is refused.
func parseTimeText(text string) (time.Time, error) {
	parsed, err := parseRFC3339UTC(text)
	if err != nil {
		return time.Time{}, fmt.Errorf("PR-E001 naive or malformed time %q", text)
	}
	return parsed, nil
}

// compareTimeText orders two times under the declared skew policy: within the
// skew they are indistinguishable and order equal, beyond it the UTC instant
// decides. The host clock is never consulted.
func compareTimeText(left, right string, policy EvalPolicy) (int, EvalResult, bool) {
	a, err := parseTimeText(left)
	if err != nil {
		return 0, evalIndeterminate(err.Error()), false
	}
	b, err := parseTimeText(right)
	if err != nil {
		return 0, evalIndeterminate(err.Error()), false
	}
	return orderTimes(a, b, policy), EvalResult{}, true
}

func orderTimes(a, b time.Time, policy EvalPolicy) int {
	delta := a.Sub(b)
	if delta < 0 {
		delta = -delta
	}
	if policy.MaxClockSkew > 0 && delta <= policy.MaxClockSkew {
		return 0
	}
	switch {
	case a.Before(b):
		return -1
	case a.After(b):
		return 1
	default:
		return 0
	}
}

// numericBound types a predicate's declared numeric bound. The bound's kind is
// fixed by the predicate kind (numeric), and its unit by the atom.
func numericBound(text, unit string) (AttributeValue, error) {
	value, err := parseNumberText(text)
	if err != nil {
		return AttributeValue{}, err
	}
	value.Unit = unit
	return value, nil
}

// atomOperand is the typed operand of an atom. The raw authored operand is kept
// on the atom so its JSON kind survives; an atom built without one carries only
// text, which can equal a string and nothing else.
func atomOperand(atom Atom) (AttributeValue, error) {
	if atom.Operand != nil {
		return AttributeValueOf(atom.Operand)
	}
	return AttributeValue{Kind: ValueString, Str: atom.Value}, nil
}

// predicateEvaluators is the per-kind evaluator table. A registered kind must
// have a row (the truth-table gate checks it), and an unregistered kind is
// Indeterminate, never a default.
var predicateEvaluators = map[string]func(Atom, any, EvalPolicy) EvalResult{
	"eq":               evalEq,
	"in":               evalIn,
	"max":              evalMax,
	"min":              evalMin,
	"window":           evalWindow,
	"sum_max":          evalSumMax,
	"cosign_above":     evalCosignAbove,
	"require_approval": evalRequireApproval,
}

// evalRequireApproval: a projected non-amount approval rule (R3 slice
// c / D-06). When the atom applies to the action, approval is always
// required (role/dual enforced by the validator's obligation path).
func evalRequireApproval(atom Atom, observed any, policy EvalPolicy) EvalResult {
	return EvalResult{Outcome: EvalIndeterminate,
		Reason: "an approval is required for this action",
		Code:   EvalCodeApprovalRequired}
}

func evalMax(atom Atom, observed any, policy EvalPolicy) EvalResult {
	return evalBound(atom, observed, true, policy)
}

func evalMin(atom Atom, observed any, policy EvalPolicy) EvalResult {
	return evalBound(atom, observed, false, policy)
}

// EvaluateAtom is the total local evaluator (P3-R01) under the zero policy:
// exactly one of True, False or Indeterminate for every (predicate, envelope)
// pair. It returns the observed value for receipts.
func EvaluateAtom(atom Atom, view map[string]any) (EvalResult, any) {
	return EvaluateAtomWithPolicy(atom, view, EvalPolicy{})
}

// EvaluateAtomWithPolicy is EvaluateAtom under the declared evaluation policy
// (the profile's skew, the predicate's window convention).
func EvaluateAtomWithPolicy(atom Atom, view map[string]any, policy EvalPolicy) (EvalResult, any) {
	evaluator, ok := predicateEvaluators[atom.Type]
	if !ok {
		return evalIndeterminate(fmt.Sprintf(
			"PR-E001 unregistered predicate kind %q", atom.Type)), nil
	}
	observed, err := Resolve(view, atom.Path)
	if err != nil {
		return evalIndeterminate("PR-E008 attribute " + atom.Path + " is missing"), nil
	}
	result := evaluator(atom, observed, policy)
	if result.Outcome != EvalTrue {
		result.Reason = atom.Path + ": " + result.Reason
	}
	return result, observed
}

func evalEq(atom Atom, observed any, policy EvalPolicy) EvalResult {
	value, result, ok := typedObserved(observed)
	if !ok {
		return result
	}
	operand, err := atomOperand(atom)
	if err != nil {
		return evalIndeterminate(err.Error())
	}
	equal, result, ok := equalValues(value, operand, policy)
	if !ok {
		return result
	}
	if equal {
		return evalTrue()
	}
	return evalFalse("value differs from the eq operand")
}

func evalIn(atom Atom, observed any, policy EvalPolicy) EvalResult {
	value, result, ok := typedObserved(observed)
	if !ok {
		return result
	}
	if len(atom.Values) == 0 {
		return evalIndeterminate("PR-E001 in predicate has no values")
	}
	unknown := ""
	for _, raw := range atom.Values {
		candidate, err := AttributeValueOf(raw)
		if err != nil {
			unknown = err.Error()
			continue
		}
		equal, result, ok := equalValues(value, candidate, policy)
		if !ok {
			unknown = result.Reason
			continue
		}
		if equal {
			return evalTrue()
		}
	}
	if unknown != "" {
		return evalIndeterminate(unknown)
	}
	return evalFalse("value is not in the allowed set")
}

func evalBound(atom Atom, observed any, upper bool, policy EvalPolicy) EvalResult {
	value, result, ok := typedObserved(observed)
	if !ok {
		return result
	}
	bound, err := numericBound(atom.Value, atom.Unit)
	if err != nil {
		return evalIndeterminate("PR-E001 malformed bound: " + err.Error())
	}
	order, result, ok := compareValues(value, bound, policy)
	if !ok {
		return result
	}
	if upper && order > 0 {
		return evalFalse(fmt.Sprintf("%s exceeds the max bound %s",
			value.Num.RatString(), bound.Num.RatString()))
	}
	if !upper && order < 0 {
		return evalFalse(fmt.Sprintf("%s is below the min bound %s",
			value.Num.RatString(), bound.Num.RatString()))
	}
	return evalTrue()
}

func evalWindow(atom Atom, observed any, policy EvalPolicy) EvalResult {
	// R09: the boundary convention is declared by the predicate; without one
	// the result is Indeterminate, never an implicit closed window.
	if atom.Boundary != WindowHalfOpen && atom.Boundary != WindowClosed {
		return evalIndeterminate("PR-E009 window boundary convention is not declared")
	}
	start, err := parseTimeText(atom.Start)
	if err != nil {
		return evalIndeterminate("PR-E001 malformed window start")
	}
	end, err := parseTimeText(atom.End)
	if err != nil {
		return evalIndeterminate("PR-E001 malformed window end")
	}
	at, err := windowTime(observed)
	if err != nil {
		return evalIndeterminate(err.Error())
	}
	if orderTimes(at, start, policy) < 0 {
		return evalFalse("time is before the window")
	}
	order := orderTimes(at, end, policy)
	if atom.Boundary == WindowHalfOpen {
		if order >= 0 {
			return evalFalse("time is at or past the window's exclusive end")
		}
	} else if order > 0 {
		return evalFalse("time is after the window")
	}
	return evalTrue()
}

// windowTime is the time domain of a window predicate: a timestamp string or a
// tagged time. A naive timestamp has no zone and is Indeterminate.
func windowTime(observed any) (time.Time, error) {
	if text, ok := observed.(string); ok {
		parsed, err := time.Parse(time.RFC3339, text)
		if err != nil {
			return time.Time{}, fmt.Errorf("PR-E001 naive or malformed timestamp %q", text)
		}
		return parsed.UTC(), nil
	}
	value, err := AttributeValueOf(observed)
	if err != nil {
		return time.Time{}, err
	}
	if value.Kind != ValueTime {
		return time.Time{}, fmt.Errorf("PR-E004 cross-kind comparison: %s vs time", value.Kind)
	}
	parsed, err := time.Parse(time.RFC3339, value.Str)
	if err != nil {
		return time.Time{}, fmt.Errorf("PR-E001 malformed timestamp %q", value.Str)
	}
	return parsed.UTC(), nil
}

func evalSumMax(atom Atom, observed any, policy EvalPolicy) EvalResult {
	value, result, ok := typedObserved(observed)
	if !ok {
		return result
	}
	bound, err := numericBound(atom.Max, atom.Unit)
	if err != nil {
		return evalIndeterminate("PR-E001 malformed cap: " + err.Error())
	}
	order, result, ok := compareValues(value, bound, policy)
	if !ok {
		return result
	}
	if order > 0 {
		return evalFalse("amount exceeds the cap")
	}
	// Under the cap the cumulative spend is not in the predicate view: the
	// budget ledger decides, so the local answer is Indeterminate, never True.
	return EvalResult{Outcome: EvalIndeterminate,
		Reason: "the cumulative budget sum needs the budget ledger",
		Code:   EvalCodeBudgetRequired}
}

func evalCosignAbove(atom Atom, observed any, policy EvalPolicy) EvalResult {
	value, result, ok := typedObserved(observed)
	if !ok {
		return result
	}
	threshold, err := numericBound(atom.Value, atom.Unit)
	if err != nil {
		return evalIndeterminate("PR-E001 malformed threshold: " + err.Error())
	}
	order, result, ok := compareValues(value, threshold, policy)
	if !ok {
		return result
	}
	if order > 0 {
		return EvalResult{Outcome: EvalIndeterminate,
			Reason: "an approval is required above the threshold",
			Code:   EvalCodeApprovalRequired}
	}
	return evalTrue()
}
