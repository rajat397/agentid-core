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
}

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
	rational, ok := new(big.Rat).SetString(trimmed)
	if !ok {
		return AttributeValue{}, fmt.Errorf("PR-E001: %q is not an exact decimal", text)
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

// compareValues orders two values. Only the numeric family (int and decimal
// share the exact rational order) and strings have an order; any other pair is
// a cross-kind comparison, which is Indeterminate (P3-R03 / PR-E004). Units
// must agree exactly, including unitless versus unit-bearing.
func compareValues(left, right AttributeValue) (int, EvalResult, bool) {
	if isNumericKind(left.Kind) && isNumericKind(right.Kind) {
		if left.Unit != right.Unit {
			return 0, evalIndeterminate(fmt.Sprintf(
				"PR-E004 unit mismatch: %q vs %q", left.Unit, right.Unit)), false
		}
		return left.Num.Cmp(right.Num), EvalResult{}, true
	}
	if left.Kind == ValueString && right.Kind == ValueString {
		return strings.Compare(left.Str, right.Str), EvalResult{}, true
	}
	return 0, evalIndeterminate(fmt.Sprintf(
		"PR-E004 cross-kind comparison: %s vs %s", left.Kind, right.Kind)), false
}

// equalValues is typed equality. Kinds never convert into each other.
func equalValues(left, right AttributeValue) (bool, EvalResult, bool) {
	if left.Kind == ValueBool && right.Kind == ValueBool {
		return left.Bool == right.Bool, EvalResult{}, true
	}
	if left.Kind == ValueTime && right.Kind == ValueTime {
		return left.Str == right.Str, EvalResult{}, true
	}
	order, result, ok := compareValues(left, right)
	if !ok {
		return false, result, false
	}
	return order == 0, EvalResult{}, true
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
var predicateEvaluators = map[string]func(Atom, any) EvalResult{
	"eq":           evalEq,
	"in":           evalIn,
	"max":          func(atom Atom, observed any) EvalResult { return evalBound(atom, observed, true) },
	"min":          func(atom Atom, observed any) EvalResult { return evalBound(atom, observed, false) },
	"window":       evalWindow,
	"sum_max":      evalSumMax,
	"cosign_above": evalCosignAbove,
}

// EvaluateAtom is the total local evaluator (P3-R01): exactly one of True,
// False or Indeterminate for every (predicate, envelope) pair. It returns the
// observed value for receipts.
func EvaluateAtom(atom Atom, view map[string]any) (EvalResult, any) {
	evaluator, ok := predicateEvaluators[atom.Type]
	if !ok {
		return evalIndeterminate(fmt.Sprintf(
			"PR-E001 unregistered predicate kind %q", atom.Type)), nil
	}
	observed, err := Resolve(view, atom.Path)
	if err != nil {
		return evalIndeterminate("PR-E008 attribute " + atom.Path + " is missing"), nil
	}
	result := evaluator(atom, observed)
	if result.Outcome != EvalTrue {
		result.Reason = atom.Path + ": " + result.Reason
	}
	return result, observed
}

func evalEq(atom Atom, observed any) EvalResult {
	value, result, ok := typedObserved(observed)
	if !ok {
		return result
	}
	operand, err := atomOperand(atom)
	if err != nil {
		return evalIndeterminate(err.Error())
	}
	equal, result, ok := equalValues(value, operand)
	if !ok {
		return result
	}
	if equal {
		return evalTrue()
	}
	return evalFalse("value differs from the eq operand")
}

func evalIn(atom Atom, observed any) EvalResult {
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
		equal, result, ok := equalValues(value, candidate)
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

func evalBound(atom Atom, observed any, upper bool) EvalResult {
	value, result, ok := typedObserved(observed)
	if !ok {
		return result
	}
	bound, err := numericBound(atom.Value, atom.Unit)
	if err != nil {
		return evalIndeterminate("PR-E001 malformed bound: " + err.Error())
	}
	order, result, ok := compareValues(value, bound)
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

func evalWindow(atom Atom, observed any) EvalResult {
	start, err := time.Parse(time.RFC3339, atom.Start)
	if err != nil {
		return evalIndeterminate("PR-E001 malformed window start")
	}
	end, err := time.Parse(time.RFC3339, atom.End)
	if err != nil {
		return evalIndeterminate("PR-E001 malformed window end")
	}
	at, err := windowTime(observed)
	if err != nil {
		return evalIndeterminate(err.Error())
	}
	// Closed [start, end] is today's convention; P3-R09 (a declared boundary
	// convention, half-open recommended) is not yet decided.
	if at.Before(start) || at.After(end) {
		return evalFalse("time is outside the window")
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

func evalSumMax(atom Atom, observed any) EvalResult {
	value, result, ok := typedObserved(observed)
	if !ok {
		return result
	}
	bound, err := numericBound(atom.Max, atom.Unit)
	if err != nil {
		return evalIndeterminate("PR-E001 malformed cap: " + err.Error())
	}
	order, result, ok := compareValues(value, bound)
	if !ok {
		return result
	}
	if order > 0 {
		return evalFalse("amount exceeds the cap")
	}
	// Under the cap the cumulative spend is not in the predicate view: the
	// budget ledger decides, so the local answer is Indeterminate, never True.
	return evalIndeterminate("the cumulative budget sum needs the budget ledger")
}

func evalCosignAbove(atom Atom, observed any) EvalResult {
	value, result, ok := typedObserved(observed)
	if !ok {
		return result
	}
	threshold, err := numericBound(atom.Value, atom.Unit)
	if err != nil {
		return evalIndeterminate("PR-E001 malformed threshold: " + err.Error())
	}
	order, result, ok := compareValues(value, threshold)
	if !ok {
		return result
	}
	if order > 0 {
		return evalIndeterminate("an approval is required above the threshold")
	}
	return evalTrue()
}
