package agentid

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// This file is the delegation lattice (ideal-state P2). A child constraint
// document is only ever constructed by Attenuate, which checks every
// dimension against its parent and refuses any dimension it cannot compare.

const (
	// AttenuationViolationCode is a child that exceeds its parent (AT-E001).
	AttenuationViolationCode = "attenuation_violation"
	// UnknownDimensionCode is a predicate kind with no registered rule
	// (AT-E001). It aborts issuance; it never passes through unchecked.
	UnknownDimensionCode = "unknown_dimension"
	// IndeterminateCode is a malformed value, a unit mismatch or an integer
	// overflow (AT-E005). Indeterminate blocks a consequential action; it is
	// never allow.
	IndeterminateCode = "indeterminate"
)

// DefaultDepthCap is the V1 profile cap on chain depth (P2-R03; the runtime
// equivalent is Profile.MaxChainLength).
const DefaultDepthCap = 3

// AttenuationError is a classified attenuation failure.
type AttenuationError struct {
	Code      string
	Dimension string
	Detail    string
}

func (e *AttenuationError) Error() string {
	switch e.Code {
	case UnknownDimensionCode:
		return fmt.Sprintf("unknown_dimension: %s: %s", e.Dimension, e.Detail)
	case IndeterminateCode:
		return fmt.Sprintf("indeterminate: %s: %s", e.Dimension, e.Detail)
	default:
		return fmt.Sprintf("attenuation violated: %s: %s", e.Dimension, e.Detail)
	}
}

func attenuationViolation(dimension, format string, args ...any) error {
	return &AttenuationError{Code: AttenuationViolationCode, Dimension: dimension,
		Detail: fmt.Sprintf(format, args...)}
}

func unknownDimension(dimension, format string, args ...any) error {
	return &AttenuationError{Code: UnknownDimensionCode, Dimension: dimension,
		Detail: fmt.Sprintf(format, args...)}
}

func indeterminate(dimension, format string, args ...any) error {
	return &AttenuationError{Code: IndeterminateCode, Dimension: dimension,
		Detail: fmt.Sprintf(format, args...)}
}

// IsIndeterminate reports whether err is an indeterminate attenuation result
// (malformed value, unit mismatch or overflow). Indeterminate blocks.
func IsIndeterminate(err error) bool {
	var att *AttenuationError
	return errors.As(err, &att) && att.Code == IndeterminateCode
}

// IsUnknownDimension reports whether err is an unregistered predicate kind.
func IsUnknownDimension(err error) bool {
	var att *AttenuationError
	return errors.As(err, &att) && att.Code == UnknownDimensionCode
}

// attenuationValidationResult maps a lattice failure to the validator's
// three-valued outcome: indeterminate stays indeterminate, everything else is
// invalid. Neither outcome is ever "valid".
func attenuationValidationResult(err error) ValidationResult {
	if IsIndeterminate(err) {
		return ValidationResult{Outcome: "indeterminate", Reason: ChainErrIndeterminate + ": " + err.Error()}
	}
	return ValidationResult{Outcome: "invalid", Reason: ChainErrAttenuation + ": " + err.Error()}
}

// ApprovalObligation is one required approval at a hop (P2 §3). The set
// unions along the chain: a child may add an obligation but never remove or
// weaken one.
type ApprovalObligation struct {
	ApproverRole string
	Dual         bool
	Reason       string
}

// key is an obligation's identity. The whole tuple is the identity, so a child
// cannot keep the role but drop `dual` or rewrite the reason.
func (o ApprovalObligation) key() string {
	return o.ApproverRole + "\x00" + fmt.Sprintf("%t", o.Dual) + "\x00" + o.Reason
}

// Constraints is the typed lattice view of one hop's constraint document.
//
// The wire form keeps constraints as a JSON object and keeps expiry and depth
// on the delegation itself. This view parses that object once so every
// dimension is compared through typed values; Document keeps the original wire
// form so the meet returns exactly what was requested.
type Constraints struct {
	Document map[string]any

	Permissions []Permission
	Predicates  []Atom
	Budgets     []BudgetRef // hierarchical caps (P2 §3)
	Obligations []ApprovalObligation
	DataClasses []string // nil = the dimension is absent

	Audience string // "aud" pin
	Stage    string // stage ceiling

	// ExpiresAt and Depth are hop dimensions (delegation fields on the wire).
	// Zero values mean "not part of this comparison".
	ExpiresAt string
	Depth     int
}

// ParseConstraints builds the typed view. A malformed dimension is
// indeterminate; an unregistered predicate kind is unknown_dimension.
func ParseConstraints(document map[string]any) (Constraints, error) {
	if document == nil {
		return Constraints{}, indeterminate("constraints", "constraints must be an object")
	}
	view := Constraints{Document: document}
	if raw, ok := document["permissions"]; ok {
		if _, isList := raw.([]any); !isList {
			return Constraints{}, indeterminate("permissions", "permissions must be a list of {action, system} objects")
		}
	}
	if raw, ok := document["predicates"]; ok {
		if _, isList := raw.([]any); !isList {
			return Constraints{}, indeterminate("predicates", "predicates must be a list")
		}
	}
	// The attenuation registry, keyed by canonical kind, decides whether a
	// predicate kind can be narrowed (P2-R04). An alias name is not canonical.
	for i, raw := range AsSlice(document["predicates"]) {
		item := AsMap(raw)
		if item == nil {
			return Constraints{}, indeterminate("predicates", "predicates[%d] must be an object", i)
		}
		kind := stringField(item, "type")
		if _, ok := predicateAttenuation[kind]; !ok {
			return Constraints{}, unknownDimension(kind, "predicates[%d] has no registered attenuation rule", i)
		}
	}
	permissions, atoms, err := Normalize(document)
	if err != nil {
		return Constraints{}, indeterminate("constraints", "%v", err)
	}
	for _, permission := range permissions {
		if strings.TrimSpace(permission.Action) == "" || strings.TrimSpace(permission.System) == "" {
			return Constraints{}, indeterminate("permissions", "each permission needs a non-empty action and system")
		}
	}
	view.Permissions = permissions
	view.Predicates = atoms
	if raw, ok := document["aud"]; ok {
		audience, isString := raw.(string)
		if !isString {
			return Constraints{}, indeterminate("aud", "aud must be a string")
		}
		view.Audience = audience
	}
	if raw, ok := document["stage"]; ok {
		stage, isString := raw.(string)
		if !isString || (stage != "" && !StageIsValid(stage)) {
			return Constraints{}, indeterminate("stage", "stage must be a known stage")
		}
		view.Stage = stage
	}
	if raw, ok := document["budgets"]; ok {
		budgets, err := parseBudgets(raw)
		if err != nil {
			return Constraints{}, err
		}
		view.Budgets = budgets
	}
	if raw, ok := document["obligations"]; ok {
		obligations, err := parseObligations(raw)
		if err != nil {
			return Constraints{}, err
		}
		view.Obligations = obligations
	}
	if raw, ok := document["data_classes"]; ok {
		classes, err := parseDataClasses(raw)
		if err != nil {
			return Constraints{}, err
		}
		view.DataClasses = classes
	}
	return view, nil
}

// parseBudgets reads the P2 §3 `budgets` list: {key, cap: {amount, unit}}.
// The key must be path-structured and appear once; the amount is exact
// integer minor units; a missing unit or cap is malformed (indeterminate).
func parseBudgets(raw any) ([]BudgetRef, error) {
	items, isList := raw.([]any)
	if !isList {
		return nil, indeterminate("budgets", "budgets must be a list of {key, cap}")
	}
	seen := make(map[string]bool, len(items))
	out := make([]BudgetRef, 0, len(items))
	for i, item := range items {
		m := AsMap(item)
		if m == nil {
			return nil, indeterminate("budgets", "budgets[%d] must be an object", i)
		}
		key := stringField(m, "key")
		if _, err := budgetAncestorKeys(key); err != nil {
			return nil, indeterminate("budgets", "budgets[%d]: %v", i, err)
		}
		if seen[key] {
			return nil, indeterminate("budgets", "budgets[%d] repeats key %q", i, key)
		}
		seen[key] = true
		capMap := AsMap(m["cap"])
		if capMap == nil {
			return nil, indeterminate("budgets", "budgets[%d] needs cap {amount, unit}", i)
		}
		amount, err := exactInt64(capMap["amount"])
		if err != nil || amount < 0 {
			return nil, indeterminate("budgets",
				"budgets[%d]: cap amount must be non-negative integer minor units", i)
		}
		unit := stringField(capMap, "unit")
		if unit == "" {
			return nil, indeterminate("budgets", "budgets[%d]: cap unit is required", i)
		}
		out = append(out, BudgetRef{Key: key, Cap: BudgetCap{Amount: amount, Unit: unit}})
	}
	return out, nil
}

func parseObligations(raw any) ([]ApprovalObligation, error) {
	items, isList := raw.([]any)
	if !isList {
		return nil, indeterminate("obligations", "obligations must be a list")
	}
	out := make([]ApprovalObligation, 0, len(items))
	for i, item := range items {
		m := AsMap(item)
		if m == nil {
			return nil, indeterminate("obligations", "obligations[%d] must be an object", i)
		}
		role := stringField(m, "approver_role")
		if strings.TrimSpace(role) == "" {
			return nil, indeterminate("obligations", "obligations[%d] needs an approver_role", i)
		}
		dual := false
		if value, ok := m["dual"]; ok {
			boolean, isBool := value.(bool)
			if !isBool {
				return nil, indeterminate("obligations", "obligations[%d].dual must be a boolean", i)
			}
			dual = boolean
		}
		reason := stringField(m, "reason")
		if _, ok := m["reason"]; ok && reason == "" {
			return nil, indeterminate("obligations", "obligations[%d].reason must be a non-empty string", i)
		}
		out = append(out, ApprovalObligation{ApproverRole: role, Dual: dual, Reason: reason})
	}
	return out, nil
}

func parseDataClasses(raw any) ([]string, error) {
	items, isList := raw.([]any)
	if !isList {
		return nil, indeterminate("data_classes", "data_classes must be a list of strings")
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		class, isString := item.(string)
		if !isString || strings.TrimSpace(class) == "" {
			return nil, indeterminate("data_classes", "data_classes[%d] must be a non-empty string", i)
		}
		out = append(out, class)
	}
	return out, nil
}

// Attenuate is the single lattice meet (P2-R01). It checks the requested child
// against its parent on every dimension and returns the child only when it is
// equal or narrower everywhere:
//
//   - a widening is an attenuation violation (AT-E001);
//   - a predicate kind with no registered rule is unknown_dimension (AT-E001);
//   - a malformed value, unit mismatch or overflow is indeterminate (AT-E005).
//
// There is no second attenuation path: issuance, use-time verification and
// the string facade all call this function.
func Attenuate(parent, child Constraints) (Constraints, error) {
	if err := attenuatePermissions(parent.Permissions, child.Permissions); err != nil {
		return Constraints{}, err
	}
	if err := attenuateAudience(parent.Audience, child.Audience); err != nil {
		return Constraints{}, err
	}
	if err := attenuateStage(parent.Stage, child.Stage); err != nil {
		return Constraints{}, err
	}
	if err := attenuatePredicates(parent.Predicates, child.Predicates); err != nil {
		return Constraints{}, err
	}
	if err := attenuateBudgets(parent.Budgets, child.Budgets); err != nil {
		return Constraints{}, err
	}
	if err := attenuateObligations(parent.Obligations, child.Obligations); err != nil {
		return Constraints{}, err
	}
	if err := attenuateDataClasses(parent.DataClasses, child.DataClasses); err != nil {
		return Constraints{}, err
	}
	if err := attenuateExpiry(parent.ExpiresAt, child.ExpiresAt); err != nil {
		return Constraints{}, err
	}
	if err := attenuateDepth(child.Depth); err != nil {
		return Constraints{}, err
	}
	return child, nil
}

// attenuatePermissions compares exact (action, system) pairs. The action list
// and the system list are never intersected separately: a pair is granted only
// when the parent grants that exact pair (P2-R02).
func attenuatePermissions(parent, child []Permission) error {
	granted := make(map[Permission]bool, len(parent))
	for _, permission := range parent {
		granted[permission] = true
	}
	for _, permission := range child {
		if !granted[permission] {
			return attenuationViolation("permissions",
				"child pair (%s, %s) is not granted by the parent",
				permission.Action, permission.System)
		}
	}
	return nil
}

func attenuateAudience(parent, child string) error {
	if parent != "" && child != parent {
		return attenuationViolation("aud", "child audience %q differs from the parent pin %q", child, parent)
	}
	return nil
}

func attenuateStage(parent, child string) error {
	if parent == "" {
		return nil
	}
	if !StageWithin(parent, child) {
		return attenuationViolation("stage", "child stage %q exceeds the parent ceiling %q", child, parent)
	}
	return nil
}

func attenuateObligations(parent, child []ApprovalObligation) error {
	carried := make(map[string]bool, len(child))
	for _, obligation := range child {
		carried[obligation.key()] = true
	}
	for _, obligation := range parent {
		if !carried[obligation.key()] {
			return attenuationViolation("obligations",
				"child dropped or weakened the parent obligation %q", obligation.ApproverRole)
		}
	}
	return nil
}

func attenuateDataClasses(parent, child []string) error {
	if parent == nil {
		return nil
	}
	allowed := make(map[string]bool, len(parent))
	for _, class := range parent {
		allowed[class] = true
	}
	for _, class := range child {
		if !allowed[class] {
			return attenuationViolation("data_classes",
				"child data class %q is not allowed by the parent", class)
		}
	}
	return nil
}

// attenuateBudgets is the budget dimension of P2-R03. A child may not raise a
// cap, change a unit or remove a parent key, and a child-only key added under
// a parent-capped path must respect every capped ancestor (its cap is at most
// the tightest ancestor cap, in that ancestor's unit). A unit that cannot be
// compared - different from the parent's, or outside the known unit registry -
// is indeterminate, never allow (P2-R10).
func attenuateBudgets(parent, child []BudgetRef) error {
	parentCaps, err := budgetCapMap("parent", parent)
	if err != nil {
		return err
	}
	childCaps, err := budgetCapMap("child", child)
	if err != nil {
		return err
	}
	for key, parentCap := range parentCaps {
		childCap, ok := childCaps[key]
		if !ok {
			return attenuationViolation("budgets",
				"child removed the parent budget key %q", key)
		}
		if err := compareBudgetCaps(key, parentCap, childCap); err != nil {
			return err
		}
	}
	for key, childCap := range childCaps {
		if _, ok := parentCaps[key]; ok {
			continue
		}
		ancestors, err := budgetAncestorKeys(key)
		if err != nil {
			return indeterminate("budgets", "%v", err)
		}
		for _, ancestor := range ancestors[:len(ancestors)-1] {
			parentCap, ok := parentCaps[ancestor]
			if !ok {
				continue
			}
			if err := compareBudgetCaps(key+" under "+ancestor, parentCap, childCap); err != nil {
				return err
			}
		}
	}
	return nil
}

// budgetCapMap validates one side's budget entries and keys them by path. A
// duplicate key is indeterminate (two caps at one key have no lattice order),
// as is a negative amount or an unknown unit.
func budgetCapMap(side string, refs []BudgetRef) (map[string]BudgetCap, error) {
	caps := make(map[string]BudgetCap, len(refs))
	for _, ref := range refs {
		if _, err := budgetAncestorKeys(ref.Key); err != nil {
			return nil, indeterminate("budgets", "%s: %v", side, err)
		}
		if _, exists := caps[ref.Key]; exists {
			return nil, indeterminate("budgets", "%s declares key %q more than once", side, ref.Key)
		}
		if ref.Cap.Amount < 0 {
			return nil, indeterminate("budgets", "%s cap at %q is negative", side, ref.Key)
		}
		if _, err := unitDecimals(ref.Cap.Unit); err != nil {
			return nil, indeterminate("budgets", "%s: %v", side, err)
		}
		caps[ref.Key] = ref.Cap
	}
	return caps, nil
}

// compareBudgetCaps requires child <= parent in the same known unit.
func compareBudgetCaps(label string, parentCap, childCap BudgetCap) error {
	if childCap.Unit != parentCap.Unit {
		return indeterminate("budgets",
			"%s: child unit %q cannot be compared with the parent unit %q",
			label, childCap.Unit, parentCap.Unit)
	}
	if childCap.Amount > parentCap.Amount {
		return attenuationViolation("budgets",
			"%s: child cap %d exceeds the parent cap %d",
			label, childCap.Amount, parentCap.Amount)
	}
	return nil
}

func attenuateExpiry(parent, child string) error {
	if parent == "" {
		return nil
	}
	parentTime, err := time.Parse(time.RFC3339, parent)
	if err != nil {
		return indeterminate("expiry", "parent expiry %q is malformed", parent)
	}
	if child == "" {
		return attenuationViolation("expiry",
			"child has no expiry while the parent expires at %s", parent)
	}
	childTime, err := time.Parse(time.RFC3339, child)
	if err != nil {
		return indeterminate("expiry", "child expiry %q is malformed", child)
	}
	if childTime.After(parentTime) {
		return attenuationViolation("expiry",
			"child expiry %s exceeds the parent expiry %s", child, parent)
	}
	return nil
}

func attenuateDepth(depth int) error {
	if depth < 0 {
		return indeterminate("depth", "depth %d is negative", depth)
	}
	if depth > DefaultDepthCap {
		return attenuationViolation("depth", "depth %d exceeds the cap %d (%s)",
			depth, DefaultDepthCap, ChainErrDepth)
	}
	return nil
}

// predicateAttenuation is the exhaustive per-kind rule table, keyed by the
// CANONICAL kind (P2-R04). A predicate kind is usable only when it has a row
// here; TestEveryRegisteredPredicateKindHasARule keeps this and predicateTypes
// in step.
var predicateAttenuation = map[string]func(parent, child Atom) error{
	"eq":               meetEq,
	"in":               meetIn,
	"max":              meetUpper,
	"min":              meetLower,
	"window":           meetWindow,
	"sum_max":          meetSumMax,
	"cosign_above":     meetLower,
	"require_approval": meetRequireApproval,
}

// meetRequireApproval (R3 slice c): a child keeps the parent's approval
// rule only by carrying the same effect scope, at least the same dual
// requirement, and the same approver role (action-set widening is
// already handled by scopeCovers; loosening any of these is a widen).
func meetRequireApproval(parent, child Atom) error {
	if child.Effect != parent.Effect {
		return attenuationViolation("require_approval", "child effect scope %q differs from parent %q", child.Effect, parent.Effect)
	}
	if parent.Dual && !child.Dual {
		return attenuationViolation("require_approval", "child drops the parent's dual-approval requirement")
	}
	if parent.ApproverRole != "" && child.ApproverRole != parent.ApproverRole {
		return attenuationViolation("require_approval", "child approver role %q differs from parent %q", child.ApproverRole, parent.ApproverRole)
	}
	return nil
}

func attenuatePredicates(parent, child []Atom) error {
	for _, atom := range parent {
		if _, ok := predicateAttenuation[atom.Type]; !ok {
			return unknownDimension(atom.Type, "parent predicate has no registered attenuation rule")
		}
	}
	for _, atom := range child {
		rule, ok := predicateAttenuation[atom.Type]
		if !ok {
			return unknownDimension(atom.Type, "child predicate has no registered attenuation rule")
		}
		// A child-only atom is not compared to anything, but its own value is
		// still checked (a malformed bound is indeterminate, never trusted).
		if err := rule(atom, atom); err != nil && IsIndeterminate(err) {
			return err
		}
	}
	for _, parentAtom := range parent {
		rule := predicateAttenuation[parentAtom.Type]
		covered := false
		for _, childAtom := range child {
			if childAtom.Type != parentAtom.Type || childAtom.Path != parentAtom.Path {
				continue
			}
			if !scopeCovers(childAtom, parentAtom) {
				continue
			}
			err := rule(parentAtom, childAtom)
			if err == nil {
				covered = true
				break
			}
			if IsIndeterminate(err) {
				return err
			}
		}
		if !covered {
			return attenuationViolation("predicates",
				"child carries no %s predicate on %s at least as narrow as the parent's",
				parentAtom.Type, parentAtom.Path)
		}
	}
	return nil
}

// scopeCovers reports whether the child atom restricts every action the parent
// atom restricted. An unscoped atom is unconditional.
func scopeCovers(child, parent Atom) bool {
	if len(child.Actions) == 0 {
		return true
	}
	if len(parent.Actions) == 0 {
		return false
	}
	allowed := make(map[string]bool, len(child.Actions))
	for _, action := range child.Actions {
		allowed[action] = true
	}
	for _, action := range parent.Actions {
		if !allowed[action] {
			return false
		}
	}
	return true
}

func meetEq(parent, child Atom) error {
	if child.Value != parent.Value {
		return attenuationViolation("eq", "child value %q differs from the parent's %q",
			child.Value, parent.Value)
	}
	return nil
}

func meetIn(parent, child Atom) error {
	allowed := make(map[string]bool, len(parent.Values))
	for _, value := range parent.Values {
		allowed[fmt.Sprint(value)] = true
	}
	for _, value := range child.Values {
		if !allowed[fmt.Sprint(value)] {
			return attenuationViolation("in", "child value %v is not in the parent set", value)
		}
	}
	return nil
}

func meetUpper(parent, child Atom) error {
	cmp, err := compareBounds(parent, child)
	if err != nil {
		return err
	}
	if cmp > 0 {
		return attenuationViolation(parent.Type, "child bound %s exceeds the parent bound %s",
			boundText(child), boundText(parent))
	}
	return nil
}

func meetLower(parent, child Atom) error {
	cmp, err := compareBounds(parent, child)
	if err != nil {
		return err
	}
	if cmp < 0 {
		return attenuationViolation(parent.Type, "child bound %s is below the parent bound %s",
			boundText(child), boundText(parent))
	}
	return nil
}

func meetSumMax(parent, child Atom) error {
	if child.Key != parent.Key {
		return attenuationViolation("sum_max", "child budget key %q differs from the parent key %q",
			child.Key, parent.Key)
	}
	// An all-time cap is cumulative and therefore at least as narrow as any
	// windowed cap; a windowed child under an all-time parent resets spend and
	// widens. A shorter window is narrower than a longer one.
	if parent.PeriodSeconds == 0 {
		if child.PeriodSeconds != 0 {
			return attenuationViolation("sum_max",
				"child period %ds resets an all-time parent budget", child.PeriodSeconds)
		}
	} else if child.PeriodSeconds > parent.PeriodSeconds {
		return attenuationViolation("sum_max", "child period %ds extends the parent period %ds",
			child.PeriodSeconds, parent.PeriodSeconds)
	}
	return meetUpper(parent, child)
}

func meetWindow(parent, child Atom) error {
	// The boundary convention changes the set a window denotes, so a child may
	// not drop it or turn a half-open parent into a closed child at the same
	// end (P3-R09). An undeclared convention cannot be ordered.
	for _, atom := range []Atom{parent, child} {
		if atom.Boundary != WindowHalfOpen && atom.Boundary != WindowClosed {
			return indeterminate("window", "boundary convention %q is not declared", atom.Boundary)
		}
	}
	parentStart, err := time.Parse(time.RFC3339, parent.Start)
	if err != nil {
		return indeterminate("window", "parent start %q is malformed", parent.Start)
	}
	parentEnd, err := time.Parse(time.RFC3339, parent.End)
	if err != nil {
		return indeterminate("window", "parent end %q is malformed", parent.End)
	}
	childStart, err := time.Parse(time.RFC3339, child.Start)
	if err != nil {
		return indeterminate("window", "child start %q is malformed", child.Start)
	}
	childEnd, err := time.Parse(time.RFC3339, child.End)
	if err != nil {
		return indeterminate("window", "child end %q is malformed", child.End)
	}
	if childStart.Before(parentStart) || childEnd.After(parentEnd) {
		return attenuationViolation("window",
			"child window [%s, %s] is not inside the parent [%s, %s]",
			child.Start, child.End, parent.Start, parent.End)
	}
	// A closed child includes the instant a half-open parent excludes.
	if parent.Boundary == WindowHalfOpen && child.Boundary == WindowClosed && childEnd.Equal(parentEnd) {
		return attenuationViolation("window",
			"closed child includes the parent's exclusive end %s", parent.End)
	}
	return nil
}

// boundText is the numeric bound of an atom: Max for sum_max, Value otherwise.
func boundText(atom Atom) string {
	if atom.Type == "sum_max" {
		return atom.Max
	}
	return atom.Value
}

// minorValue is an exact decimal in integer minor units: units / 10^scale,
// tagged with its unit. No float ever touches a boundary comparison.
type minorValue struct {
	units int64
	scale int
	unit  string
}

// compareBounds compares the child's bound with the parent's using typed
// minor-unit arithmetic. A malformed value, a unit mismatch or an overflow is
// indeterminate (P2-R10).
func compareBounds(parent, child Atom) (int, error) {
	left, err := parseMinorValue(boundText(child), child.Unit)
	if err != nil {
		return 0, indeterminate(parent.Type, "%v", err)
	}
	right, err := parseMinorValue(boundText(parent), parent.Unit)
	if err != nil {
		return 0, indeterminate(parent.Type, "%v", err)
	}
	cmp, err := left.compare(right)
	if err != nil {
		return 0, indeterminate(parent.Type, "%v", err)
	}
	return cmp, nil
}

func parseMinorValue(text, unit string) (minorValue, error) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return minorValue{}, errors.New("empty numeric value")
	}
	negative := false
	if raw[0] == '+' || raw[0] == '-' {
		negative = raw[0] == '-'
		raw = raw[1:]
	}
	integer, fraction, _ := strings.Cut(raw, ".")
	if integer == "" && fraction == "" {
		return minorValue{}, fmt.Errorf("not numeric: %q", text)
	}
	var magnitude int64
	for _, part := range []string{integer, fraction} {
		for _, c := range part {
			if c < '0' || c > '9' {
				return minorValue{}, fmt.Errorf("not numeric: %q", text)
			}
			digit := int64(c - '0')
			if magnitude > (math.MaxInt64-digit)/10 {
				return minorValue{}, fmt.Errorf("integer overflow: %q", text)
			}
			magnitude = magnitude*10 + digit
		}
	}
	if negative {
		magnitude = -magnitude
	}
	return minorValue{units: magnitude, scale: len(fraction), unit: unit}, nil
}

func (v minorValue) compare(other minorValue) (int, error) {
	if v.unit != other.unit {
		return 0, fmt.Errorf("unit mismatch: %q vs %q", v.unit, other.unit)
	}
	scale := v.scale
	if other.scale > scale {
		scale = other.scale
	}
	left, err := scaleMinor(v.units, scale-v.scale)
	if err != nil {
		return 0, err
	}
	right, err := scaleMinor(other.units, scale-other.scale)
	if err != nil {
		return 0, err
	}
	switch {
	case left < right:
		return -1, nil
	case left > right:
		return 1, nil
	default:
		return 0, nil
	}
}

// scaleMinor multiplies by 10^by with a checked int64 bound.
func scaleMinor(units int64, by int) (int64, error) {
	for i := 0; i < by; i++ {
		if units > math.MaxInt64/10 || units < math.MinInt64/10 {
			return 0, errors.New("integer overflow while aligning decimal scales")
		}
		units *= 10
	}
	return units, nil
}
