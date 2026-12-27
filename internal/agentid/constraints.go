package agentid

import (
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

var predicateTypes = map[string]bool{
	"eq": true, "in": true, "max": true, "min": true,
	"window": true, "sum_max": true, "cosign_above": true, "require_approval": true,
}

// Permission is an explicit (action, system) pair.
type Permission struct {
	Action string
	System string
}

// Atom is one predicate over an RFC 6901 pointer into the action envelope.
type Atom struct {
	Type  string
	Path  string
	Value string
	// Operand is the authored operand with its JSON kind preserved, so the
	// evaluator never has to guess a type from text (P3-R01). Value stays the
	// canonical text spelling for attenuation and display.
	Operand       any
	Values        []any
	Max           string
	Key           string
	PeriodSeconds int
	Start         string
	End           string
	// Boundary is a window's declared boundary convention (P3-R09):
	// half_open [from, until) or closed [from, until]. Empty is undeclared,
	// which the evaluator treats as Indeterminate.
	Boundary string
	Legacy   string
	// Unit tags a numeric bound (a currency, for example) so attenuation can
	// refuse to compare different units. Empty is dimensionless.
	Unit string
	// Actions optionally scopes the atom to named envelope actions.
	// Empty means unconditional (legacy behavior). A scoped-out atom is
	// skipped by the validator and recorded as satisfied/scoped_out.
	Actions []string
	// ApproverRole and Dual are the mandate's approval rule carried on a
	// cosign_above predicate (P5-R04 role-scoped approval).
	ApproverRole string
	Dual         bool
	// Effect scopes a require_approval predicate to an effect class
	// (R3 slice c / D-06 projection of non-amount approval rules).
	Effect string
}

// Normalize translates constraints into permissions and predicate atoms.
// Legacy money-first keys are accepted as sugar for previously issued grants.
func Normalize(constraints map[string]any) ([]Permission, []Atom, error) {
	if constraints == nil {
		return nil, nil, errors.New("constraints must be an object")
	}
	var permissions []Permission
	if raw, ok := constraints["permissions"].([]any); ok {
		for _, item := range raw {
			m := AsMap(item)
			if m == nil {
				return nil, nil, errors.New("permission must be an object")
			}
			permissions = append(permissions, Permission{
				Action: stringField(m, "action"), System: stringField(m, "system"),
			})
		}
	}

	var atoms []Atom
	if raw, ok := constraints["max_amount"].(map[string]any); ok {
		atoms = append(atoms, Atom{Type: "max", Path: "/attributes/amount",
			Value: stringValue(raw["value"]), Operand: raw["value"], Legacy: "max_amount"})
	}
	if raw, ok := constraints["requires_human_approval_above"].(map[string]any); ok {
		atoms = append(atoms, Atom{Type: "cosign_above", Path: "/attributes/amount",
			Value: stringValue(raw["value"]), Operand: raw["value"],
			Legacy: "requires_human_approval_above"})
	}
	if raw, ok := constraints["budget"].(map[string]any); ok {
		atom := Atom{Type: "sum_max", Path: "/attributes/amount",
			Key: stringValue(raw["key"]), Max: stringValue(raw["value"]),
			Operand: raw["value"], Legacy: "budget"}
		if atom.Key == "" {
			atom.Key = "budget"
		}
		if seconds, ok := raw["period_seconds"]; ok {
			n, err := ExactInt(seconds)
			if err != nil {
				return nil, nil, fmt.Errorf("budget period_seconds: %w", err)
			}
			atom.PeriodSeconds = n
		}
		atoms = append(atoms, atom)
	}
	if raw, ok := constraints["predicates"].([]any); ok {
		for _, item := range raw {
			atom, err := parseAtom(AsMap(item))
			if err != nil {
				return nil, nil, err
			}
			atoms = append(atoms, atom)
		}
	}
	return permissions, atoms, nil
}

func parseAtom(raw map[string]any) (Atom, error) {
	if raw == nil {
		return Atom{}, errors.New("predicate must be an object")
	}
	kind := stringField(raw, "type")
	if !predicateTypes[kind] {
		return Atom{}, fmt.Errorf("unknown predicate type: %q", kind)
	}
	atom := Atom{Type: kind, Path: stringField(raw, "path"), Unit: stringField(raw, "unit")}
	if rawActions, ok := raw["actions"]; ok {
		list, ok := rawActions.([]any)
		if !ok || len(list) == 0 {
			return Atom{}, errors.New("predicate actions must be a non-empty list")
		}
		for _, item := range list {
			name, ok := item.(string)
			if !ok || strings.TrimSpace(name) == "" {
				return Atom{}, errors.New("predicate actions must be non-empty strings")
			}
			atom.Actions = append(atom.Actions, name)
		}
	}
	pathDefaults := map[string]bool{"eq": true, "max": true, "min": true,
		"sum_max": true, "cosign_above": true}
	if pathDefaults[kind] && atom.Path == "" {
		atom.Path = "/attributes/amount"
	}
	if atom.Path != "" && !strings.HasPrefix(atom.Path, "/") {
		atom.Path = "/attributes/" + atom.Path
	}
	switch kind {
	case "in":
		values, ok := raw["values"].([]any)
		if atom.Path == "" || !ok || len(values) == 0 {
			return Atom{}, errors.New("in predicate needs a path and a non-empty values list")
		}
		atom.Values = values
	case "require_approval":
		if eff, ok := raw["effect"].(string); ok {
			atom.Effect = eff
		}
		if role, ok := raw["approver_role"].(string); ok {
			atom.ApproverRole = role
		}
		if dual, ok := raw["dual"].(bool); ok {
			atom.Dual = dual
		}
	case "eq", "cosign_above":
		if _, ok := raw["value"]; !ok {
			return Atom{}, fmt.Errorf("%s predicate needs a value", kind)
		}
		atom.Value = stringValue(raw["value"])
		atom.Operand = raw["value"]
		if _, err := toDecimal(atom.Value); err != nil && kind == "cosign_above" {
			return Atom{}, err
		}
		if kind == "cosign_above" {
			if role, ok := raw["approver_role"].(string); ok {
				atom.ApproverRole = role
			}
			if dual, ok := raw["dual"].(bool); ok {
				atom.Dual = dual
			}
		}
	case "max", "min":
		if _, ok := raw["value"]; !ok {
			return Atom{}, fmt.Errorf("%s predicate needs a value", kind)
		}
		atom.Value = stringValue(raw["value"])
		atom.Operand = raw["value"]
		if _, err := toDecimal(atom.Value); err != nil {
			return Atom{}, err
		}
	case "sum_max":
		if _, ok := raw["max"]; !ok {
			return Atom{}, errors.New("sum_max predicate needs a max")
		}
		atom.Max = stringValue(raw["max"])
		atom.Operand = raw["max"]
		if _, err := toDecimal(atom.Max); err != nil {
			return Atom{}, err
		}
		atom.Key = stringValue(raw["key"])
		if atom.Key == "" {
			atom.Key = "budget"
		}
		if seconds, ok := raw["period_seconds"]; ok {
			n, err := ExactInt(seconds)
			if err != nil {
				return Atom{}, fmt.Errorf("period_seconds: %w", err)
			}
			atom.PeriodSeconds = n
		}
	case "window":
		atom.Start = stringField(raw, "start")
		atom.End = stringField(raw, "end")
		atom.Boundary = stringField(raw, "boundary")
		if atom.Start == "" || atom.End == "" {
			return Atom{}, errors.New("window predicate needs start and end")
		}
		if atom.Path == "" {
			atom.Path = "/time"
		}
	}
	return atom, nil
}

// Resolve follows an RFC 6901 pointer; a bare name means /attributes/<name>.
func Resolve(document any, pointer string) (any, error) {
	if !strings.HasPrefix(pointer, "/") {
		pointer = "/attributes/" + pointer
	}
	current := document
	for _, raw := range strings.Split(pointer, "/")[1:] {
		token := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		switch value := current.(type) {
		case map[string]any:
			found, ok := value[token]
			if !ok {
				return nil, fmt.Errorf("path %s not found", pointer)
			}
			current = found
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(value) {
				return nil, fmt.Errorf("path %s not found", pointer)
			}
			current = value[index]
		default:
			return nil, fmt.Errorf("path %s not found", pointer)
		}
	}
	return current, nil
}

// Evaluate returns (satisfied, observed, failure reason) for local predicates.
// It is the legacy two-valued evaluation kept for compatibility; the decision
// path evaluates through the normative typed evaluator, EvaluateAtom
// (predicate_eval.go).
func Evaluate(atom Atom, view map[string]any) (bool, any, string) {
	observed, err := Resolve(view, atom.Path)
	if err != nil {
		return false, nil, "attribute " + atom.Path + " is missing"
	}
	switch atom.Type {
	case "eq":
		return fmt.Sprint(observed) == atom.Value, observed, ""
	case "in":
		for _, candidate := range atom.Values {
			if fmt.Sprint(candidate) == fmt.Sprint(observed) {
				return true, observed, ""
			}
		}
		return false, observed, ""
	case "max", "min":
		left, err1 := toDecimal(observed)
		right, err2 := toDecimal(atom.Value)
		if err1 != nil || err2 != nil {
			return false, observed, "non-numeric observation"
		}
		if atom.Type == "max" {
			return left.Cmp(right) <= 0, observed, ""
		}
		return left.Cmp(right) >= 0, observed, ""
	case "window":
		value := fmt.Sprint(observed)
		return atom.Start <= value && value <= atom.End, observed, ""
	default:
		// sum_max and cosign_above are resolved by the validator.
		return true, observed, ""
	}
}

// toDecimal reads one decimal through the same exact grammar as the typed
// evaluator (P3-R07): only JSON number spellings, never NaN, Infinity, hex,
// rationals or a leading-dot form that big.Rat alone would accept.
func toDecimal(value any) (*big.Rat, error) {
	var text string
	switch v := value.(type) {
	case string:
		text = v
	case jsonNumber:
		text = v.String()
	case int:
		text = strconv.Itoa(v)
	case int64:
		text = strconv.FormatInt(v, 10)
	case float64:
		return nil, errors.New("floats are not allowed in signed artifacts")
	default:
		return nil, fmt.Errorf("not numeric: %T", value)
	}
	parsed, err := parseNumberText(text)
	if err != nil {
		return nil, err
	}
	return parsed.Num, nil
}

// AttenuationViolation returns a message if child widens parent, else "".
// It is the string facade over Attenuate: there is no second lattice.
func AttenuationViolation(child, parent map[string]any) string {
	childView, err := ParseConstraints(child)
	if err != nil {
		if IsIndeterminate(err) {
			return "indeterminate: " + err.Error()
		}
		return "attenuation violated: " + err.Error()
	}
	parentView, err := ParseConstraints(parent)
	if err != nil {
		if IsIndeterminate(err) {
			return "indeterminate: " + err.Error()
		}
		return "attenuation violated: " + err.Error()
	}
	if _, err := Attenuate(parentView, childView); err != nil {
		if IsIndeterminate(err) {
			return "indeterminate: " + err.Error()
		}
		return "attenuation violated: " + err.Error()
	}
	return ""
}

// Helpers for decoded JSON values.
type jsonNumber = interface {
	String() string
}

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	if num, ok := value.(jsonNumber); ok {
		return num.String()
	}
	return fmt.Sprint(value)
}

func intValue(value any) int {
	switch v := value.(type) {
	case jsonNumber:
		n, _ := strconv.Atoi(v.String())
		return n
	case int:
		return v
	case float64:
		return int(v)
	}
	return 0
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// IntValue coerces decoded JSON numeric values to int for integration harnesses.
func IntValue(value any) int { return intValue(value) }

// StringValue coerces decoded JSON values to string for integration harnesses.
func StringValue(value any) string { return stringValue(value) }
