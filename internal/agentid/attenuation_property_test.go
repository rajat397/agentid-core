package agentid

import (
	"fmt"
	"math/big"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"
)

// This file is the P2-R11 suite: property-based tests over generated
// constraints plus the mutation harness that proves the suite catches the
// historical separate-list intersection. The generator registry is keyed by
// the same canonical predicate kinds as predicateAttenuation, so a registered
// dimension without a generator is reported, never silently skipped.

func randomChoice[T any](r *rand.Rand, values []T) T { return values[r.Intn(len(values))] }

func randomAmount(r *rand.Rand) string { return fmt.Sprintf("%d", r.Intn(100)) }

func randomValues(r *rand.Rand) []any {
	pool := []any{"eu", "us", "apac"}
	var out []any
	for _, value := range pool {
		if r.Intn(2) == 0 {
			out = append(out, value)
		}
	}
	if len(out) == 0 {
		out = append(out, pool[r.Intn(len(pool))])
	}
	return out
}

var windowBase = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// predicateGenerators is the per-kind generator registry (P2-R11).
var predicateGenerators = map[string]func(*rand.Rand) Atom{
	"eq": func(r *rand.Rand) Atom {
		return Atom{Type: "eq", Path: "/attributes/amount", Value: randomAmount(r)}
	},
	"in": func(r *rand.Rand) Atom {
		return Atom{Type: "in", Path: "/attributes/region", Values: randomValues(r)}
	},
	"max": func(r *rand.Rand) Atom {
		return Atom{Type: "max", Path: "/attributes/amount", Value: randomAmount(r)}
	},
	"min": func(r *rand.Rand) Atom {
		return Atom{Type: "min", Path: "/attributes/amount", Value: randomAmount(r)}
	},
	"window": func(r *rand.Rand) Atom {
		start := windowBase.Add(time.Duration(r.Intn(1000)) * time.Hour)
		end := start.Add(time.Duration(1+r.Intn(1000)) * time.Hour)
		return Atom{Type: "window", Path: "/time", Boundary: WindowHalfOpen,
			Start: start.Format(timeLayout), End: end.Format(timeLayout)}
	},
	"sum_max": func(r *rand.Rand) Atom {
		return Atom{Type: "sum_max", Path: "/attributes/amount", Max: randomAmount(r),
			Key: "budget", PeriodSeconds: []int{0, 30, 60}[r.Intn(3)]}
	},
	"cosign_above": func(r *rand.Rand) Atom {
		return Atom{Type: "cosign_above", Path: "/attributes/amount", Value: randomAmount(r)}
	},
	"require_approval": func(r *rand.Rand) Atom {
		return Atom{Type: "require_approval",
			Effect:       randomChoice(r, []string{"", "delete", "export"}),
			ApproverRole: randomChoice(r, []string{"", "sec-lead"}),
			Dual:         r.Intn(2) == 0,
			Actions:      []string{randomChoice(r, []string{"x.do", "y.do"})}}
	},
}

func registeredPredicateKinds() []string {
	kinds := make([]string, 0, len(predicateAttenuation))
	for kind := range predicateAttenuation {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	return kinds
}

// narrowBound returns a numeric bound that is <= parent (upper) or >= parent
// (lower). It parses as an exact rational, so a decimal parent bound
// ("16.00") is never truncated to an integer.
func narrowBound(r *rand.Rand, text string, lower bool) string {
	value, ok := new(big.Rat).SetString(text)
	if !ok {
		return text
	}
	if lower {
		value.Add(value, new(big.Rat).SetFrac64(int64(r.Intn(10)), 1))
	} else {
		value.Mul(value, new(big.Rat).SetFrac64(int64(r.Intn(101)), 100))
	}
	return value.FloatString(2)
}

// narrowAtom returns an atom of the same kind that is equal or narrower under
// the P2-R03 rule for that kind.
func narrowAtom(r *rand.Rand, parent Atom) Atom {
	child := parent
	switch parent.Type {
	case "eq":
		// Equal is the only narrowing.
	case "in":
		subset := []any{}
		for _, value := range parent.Values {
			if r.Intn(2) == 0 {
				subset = append(subset, value)
			}
		}
		if len(subset) == 0 {
			subset = []any{parent.Values[r.Intn(len(parent.Values))]}
		}
		child.Values = subset
	case "max", "sum_max":
		narrowed := narrowBound(r, boundText(parent), false)
		if parent.Type == "sum_max" {
			child.Max = narrowed
			if parent.PeriodSeconds == 0 {
				child.PeriodSeconds = 0
			} else {
				child.PeriodSeconds = r.Intn(parent.PeriodSeconds + 1)
			}
		} else {
			child.Value = narrowed
		}
	case "min", "cosign_above":
		child.Value = narrowBound(r, parent.Value, true)
	case "require_approval":
		// Dual control is the only narrowing; effect/role carry over.
		child.Dual = true
	case "window":
		start, errStart := time.Parse(time.RFC3339, parent.Start)
		end, errEnd := time.Parse(time.RFC3339, parent.End)
		if errStart != nil || errEnd != nil || !end.After(start) {
			return parent
		}
		newStart := start.Add(time.Duration(r.Int63n(int64(end.Sub(start)))))
		newEnd := newStart.Add(time.Duration(r.Int63n(int64(end.Sub(newStart)) + 1)))
		child.Start = newStart.Format(timeLayout)
		child.End = newEnd.Format(timeLayout)
	}
	return child
}

func randomExpiry(r *rand.Rand) string {
	return windowBase.Add(time.Duration(r.Intn(2000)) * time.Hour).Format(timeLayout)
}

func randomConstraints(r *rand.Rand) Constraints {
	c := Constraints{}
	for i := 0; i < r.Intn(4); i++ {
		c.Permissions = append(c.Permissions, Permission{
			Action: randomChoice(r, []string{"read", "write", "delete"}),
			System: randomChoice(r, []string{"prod-db", "staging", "dev"}),
		})
	}
	kinds := registeredPredicateKinds()
	for i := 0; i < r.Intn(3); i++ {
		c.Predicates = append(c.Predicates, predicateGenerators[randomChoice(r, kinds)](r))
	}
	if r.Intn(2) == 0 {
		c.Obligations = []ApprovalObligation{{
			ApproverRole: randomChoice(r, []string{"owner", "security", "auditor"}),
			Dual:         r.Intn(2) == 0,
		}}
	}
	switch r.Intn(3) {
	case 0:
		// absent
	case 1:
		c.DataClasses = []string{}
	default:
		for _, class := range []string{"public", "pii", "phi"} {
			if r.Intn(2) == 0 {
				c.DataClasses = append(c.DataClasses, class)
			}
		}
	}
	if r.Intn(2) == 0 {
		c.ExpiresAt = randomExpiry(r)
	}
	for _, key := range []string{"org", "org/team", "org/team/agent"} {
		if r.Intn(2) == 0 {
			c.Budgets = append(c.Budgets, BudgetRef{Key: key,
				Cap: BudgetCap{Amount: int64(r.Intn(1000)), Unit: "USD"}})
		}
	}
	c.Depth = r.Intn(DefaultDepthCap + 2)
	if r.Intn(3) == 0 {
		c.Audience = "rp1"
	}
	if r.Intn(3) == 0 {
		c.Stage = StageRead
	}
	return c
}

// narrowConstraints builds a child that is equal or narrower on every
// dimension, so Attenuate must accept it.
func narrowConstraints(r *rand.Rand, parent Constraints) Constraints {
	child := Constraints{Audience: parent.Audience, Stage: parent.Stage}
	for _, p := range parent.Permissions {
		if r.Intn(2) == 0 {
			child.Permissions = append(child.Permissions, p)
		}
	}
	// Every parent predicate must be carried, so each one gets a narrowed copy.
	for _, atom := range parent.Predicates {
		child.Predicates = append(child.Predicates, narrowAtom(r, atom))
	}
	if r.Intn(2) == 0 {
		child.Predicates = append(child.Predicates,
			predicateGenerators[randomChoice(r, registeredPredicateKinds())](r))
	}
	child.Obligations = append(child.Obligations, parent.Obligations...)
	if r.Intn(2) == 0 {
		child.Obligations = append(child.Obligations, ApprovalObligation{ApproverRole: "extra"})
	}
	if parent.DataClasses != nil {
		for _, class := range parent.DataClasses {
			if r.Intn(2) == 0 {
				child.DataClasses = append(child.DataClasses, class)
			}
		}
		if child.DataClasses == nil {
			child.DataClasses = []string{}
		}
	}
	if parent.ExpiresAt != "" {
		if expiry, err := time.Parse(time.RFC3339, parent.ExpiresAt); err == nil {
			child.ExpiresAt = expiry.Add(-time.Duration(r.Intn(100)) * time.Hour).Format(timeLayout)
		}
	}
	// Every parent budget key is carried with an equal or smaller cap (a
	// removed key would widen), and a child-only key is added under a capped
	// path only when it respects every capped ancestor.
	for _, ref := range parent.Budgets {
		amount := int64(0)
		if ref.Cap.Amount > 0 {
			amount = r.Int63n(ref.Cap.Amount + 1)
		}
		child.Budgets = append(child.Budgets, BudgetRef{Key: ref.Key,
			Cap: BudgetCap{Amount: amount, Unit: ref.Cap.Unit}})
	}
	if len(parent.Budgets) > 0 && r.Intn(2) == 0 {
		base := parent.Budgets[r.Intn(len(parent.Budgets))]
		tightest := base.Cap.Amount
		ancestors, err := budgetAncestorKeys(base.Key)
		if err == nil {
			for _, ancestor := range ancestors {
				for _, ref := range parent.Budgets {
					if ref.Key == ancestor && ref.Cap.Amount < tightest {
						tightest = ref.Cap.Amount
					}
				}
			}
			amount := int64(0)
			if tightest > 0 {
				amount = r.Int63n(tightest + 1)
			}
			// A key already carried by the child would be a duplicate (two
			// caps at one key have no lattice order), so it is skipped.
			childKey := base.Key + "/session"
			exists := false
			for _, ref := range child.Budgets {
				if ref.Key == childKey {
					exists = true
					break
				}
			}
			if !exists {
				child.Budgets = append(child.Budgets, BudgetRef{Key: childKey,
					Cap: BudgetCap{Amount: amount, Unit: base.Cap.Unit}})
			}
		}
	}
	child.Depth = r.Intn(DefaultDepthCap + 1)
	return child
}

func testScopeCovers(child, parent Atom) bool {
	if len(child.Actions) == 0 {
		return true
	}
	if len(parent.Actions) == 0 {
		return false
	}
	set := map[string]bool{}
	for _, action := range child.Actions {
		set[action] = true
	}
	for _, action := range parent.Actions {
		if !set[action] {
			return false
		}
	}
	return true
}

// atomBelow is an independent test oracle (big.Rat, not the int64 minor-unit
// implementation) for child ⊑ parent on one predicate.
func atomBelow(child, parent Atom) bool {
	switch parent.Type {
	case "eq":
		return child.Value == parent.Value
	case "in":
		parentSet := map[string]bool{}
		for _, value := range parent.Values {
			parentSet[fmt.Sprint(value)] = true
		}
		for _, value := range child.Values {
			if !parentSet[fmt.Sprint(value)] {
				return false
			}
		}
		return true
	case "max", "sum_max", "min", "cosign_above":
		if child.Unit != parent.Unit {
			return false
		}
		left, okLeft := new(big.Rat).SetString(boundText(child))
		right, okRight := new(big.Rat).SetString(boundText(parent))
		if !okLeft || !okRight {
			return false
		}
		if parent.Type == "sum_max" {
			if child.Key != parent.Key {
				return false
			}
			if parent.PeriodSeconds == 0 {
				if child.PeriodSeconds != 0 {
					return false
				}
			} else if child.PeriodSeconds > parent.PeriodSeconds {
				return false
			}
		}
		if parent.Type == "min" || parent.Type == "cosign_above" {
			return left.Cmp(right) >= 0
		}
		return left.Cmp(right) <= 0
	case "require_approval":
		if child.Effect != parent.Effect {
			return false
		}
		if parent.Dual && !child.Dual {
			return false
		}
		return parent.ApproverRole == "" || child.ApproverRole == parent.ApproverRole
	case "window":
		return child.Start >= parent.Start && child.End <= parent.End
	}
	return false
}

// below reports every dimension where child is not equal or narrower than
// parent, tagged by dimension.
func below(child, parent Constraints) []string {
	var problems []string
	parentPairs := map[Permission]bool{}
	for _, p := range parent.Permissions {
		parentPairs[p] = true
	}
	for _, p := range child.Permissions {
		if !parentPairs[p] {
			problems = append(problems, fmt.Sprintf(
				"permissions: (%s, %s) is not a parent pair", p.Action, p.System))
		}
	}
	for _, pa := range parent.Predicates {
		covered := false
		for _, ca := range child.Predicates {
			if ca.Type != pa.Type || ca.Path != pa.Path || !testScopeCovers(ca, pa) {
				continue
			}
			if atomBelow(ca, pa) {
				covered = true
				break
			}
		}
		if !covered {
			problems = append(problems, fmt.Sprintf("predicates: %s %s not covered", pa.Type, pa.Path))
		}
	}
	childObligations := map[string]bool{}
	for _, o := range child.Obligations {
		childObligations[o.key()] = true
	}
	for _, o := range parent.Obligations {
		if !childObligations[o.key()] {
			problems = append(problems, "obligations: dropped "+o.ApproverRole)
		}
	}
	if parent.DataClasses != nil {
		parentClasses := map[string]bool{}
		for _, class := range parent.DataClasses {
			parentClasses[class] = true
		}
		for _, class := range child.DataClasses {
			if !parentClasses[class] {
				problems = append(problems, "data_classes: widened "+class)
			}
		}
	}
	if parent.ExpiresAt != "" {
		parentTime, errParent := time.Parse(time.RFC3339, parent.ExpiresAt)
		childTime, errChild := time.Parse(time.RFC3339, child.ExpiresAt)
		if errParent != nil || errChild != nil || childTime.After(parentTime) {
			problems = append(problems, "expiry: child exceeds parent")
		}
	}
	if child.Depth > DefaultDepthCap || child.Depth < 0 {
		problems = append(problems, "depth: over cap")
	}
	parentBudgets := map[string]BudgetCap{}
	for _, ref := range parent.Budgets {
		parentBudgets[ref.Key] = ref.Cap
	}
	childBudgets := map[string]BudgetCap{}
	for _, ref := range child.Budgets {
		childBudgets[ref.Key] = ref.Cap
	}
	for key, parentCap := range parentBudgets {
		childCap, ok := childBudgets[key]
		if !ok {
			problems = append(problems, "budgets: removed parent key "+key)
			continue
		}
		if childCap.Unit != parentCap.Unit {
			problems = append(problems, "budgets: unit changed at "+key)
			continue
		}
		if childCap.Amount > parentCap.Amount {
			problems = append(problems, fmt.Sprintf("budgets: raised %s from %d to %d",
				key, parentCap.Amount, childCap.Amount))
		}
	}
	for key, childCap := range childBudgets {
		if _, ok := parentBudgets[key]; ok {
			continue
		}
		ancestors, err := budgetAncestorKeys(key)
		if err != nil {
			continue
		}
		for _, ancestor := range ancestors[:len(ancestors)-1] {
			parentCap, ok := parentBudgets[ancestor]
			if !ok {
				continue
			}
			if childCap.Unit != parentCap.Unit || childCap.Amount > parentCap.Amount {
				problems = append(problems, fmt.Sprintf(
					"budgets: %s exceeds its ancestor %s", key, ancestor))
			}
		}
	}
	if parent.Audience != "" && child.Audience != parent.Audience {
		problems = append(problems, "aud: child is not pinned to the parent audience")
	}
	if !StageWithin(parent.Stage, child.Stage) {
		problems = append(problems, "stage: child exceeds the parent ceiling")
	}
	return problems
}

// latticeViolations runs the property over generated pairs: a narrowing child
// must be accepted, and any accepted result must be below its parent.
func latticeViolations(attenuate func(Constraints, Constraints) (Constraints, error),
	cases int, seed int64) []string {
	r := rand.New(rand.NewSource(seed))
	var problems []string
	for i := 0; i < cases; i++ {
		parent := randomConstraints(r)
		if i%2 == 0 {
			child := narrowConstraints(r, parent)
			result, err := attenuate(parent, child)
			if err != nil {
				problems = append(problems, "positive: narrowed child rejected: "+err.Error())
				continue
			}
			problems = append(problems, below(result, parent)...)
			continue
		}
		child := randomConstraints(r)
		result, err := attenuate(parent, child)
		if err != nil {
			continue
		}
		problems = append(problems, below(result, parent)...)
	}
	return problems
}

func TestAttenuateLatticeProperty(t *testing.T) {
	if problems := latticeViolations(Attenuate, 300, 7); len(problems) > 0 {
		t.Fatalf("lattice property violated (%d problems), first: %v", len(problems), problems[0])
	}
}

// TestPredicateAttenuationPerKind runs the registry kind by kind: a narrowed
// atom is always accepted, and any random atom accepted by the meet is below
// the parent under the independent oracle.
func TestPredicateAttenuationPerKind(t *testing.T) {
	for _, kind := range registeredPredicateKinds() {
		generate, ok := predicateGenerators[kind]
		if !ok {
			t.Run(kind, func(t *testing.T) {
				t.Fatalf("UNCOVERED dimension %q: no property generator", kind)
			})
			continue
		}
		t.Run(kind, func(t *testing.T) {
			r := rand.New(rand.NewSource(int64(len(kind))*7919 + 17))
			for i := 0; i < 200; i++ {
				parent := generate(r)
				narrow := narrowAtom(r, parent)
				if _, err := Attenuate(
					Constraints{Predicates: []Atom{parent}},
					Constraints{Predicates: []Atom{narrow}}); err != nil {
					t.Fatalf("narrowed atom rejected: parent %+v child %+v: %v", parent, narrow, err)
				}
				other := generate(r)
				result, err := Attenuate(
					Constraints{Predicates: []Atom{parent}},
					Constraints{Predicates: []Atom{other}})
				if err != nil {
					continue
				}
				if !atomBelow(result.Predicates[0], parent) {
					t.Fatalf("widening accepted: parent %+v child %+v", parent, result.Predicates[0])
				}
			}
		})
	}
}

// TestEveryRegisteredDimensionHasAGenerator reports a registered dimension
// without a generator instead of skipping it (P2-R11).
func TestEveryRegisteredDimensionHasAGenerator(t *testing.T) {
	var uncovered []string
	for kind := range predicateAttenuation {
		if _, ok := predicateGenerators[kind]; !ok {
			uncovered = append(uncovered, kind)
		}
	}
	sort.Strings(uncovered)
	for _, kind := range uncovered {
		t.Logf("UNCOVERED dimension %q: registered for attenuation but has no property generator", kind)
	}
	if len(uncovered) > 0 {
		t.Fatalf("registered dimensions without a generator (reported, not skipped): %v", uncovered)
	}
}

// separateListAttenuate is the historical bug: it intersects the action list
// and the system list independently and then crosses them. Everything else is
// delegated to the real meet so the harness proves the pair dimension is what
// the suite catches.
func separateListAttenuate(parent, child Constraints) (Constraints, error) {
	checked := child
	checked.Permissions = nil
	if _, err := Attenuate(parent, checked); err != nil {
		return Constraints{}, err
	}
	parentActions, parentSystems := map[string]bool{}, map[string]bool{}
	for _, p := range parent.Permissions {
		parentActions[p.Action] = true
		parentSystems[p.System] = true
	}
	childActions, childSystems := map[string]bool{}, map[string]bool{}
	for _, p := range child.Permissions {
		childActions[p.Action] = true
		childSystems[p.System] = true
	}
	out := child
	out.Permissions = nil
	for action := range parentActions {
		if !childActions[action] {
			continue
		}
		for system := range parentSystems {
			if !childSystems[system] {
				continue
			}
			out.Permissions = append(out.Permissions, Permission{Action: action, System: system})
		}
	}
	sort.Slice(out.Permissions, func(i, j int) bool {
		if out.Permissions[i].Action != out.Permissions[j].Action {
			return out.Permissions[i].Action < out.Permissions[j].Action
		}
		return out.Permissions[i].System < out.Permissions[j].System
	})
	return out, nil
}

// TestMutationHarnessCatchesSeparateListAttenuator is P2-R11's negative
// control: the same property suite passes on the real meet and fails on the
// mutant, specifically on pair semantics.
func TestMutationHarnessCatchesSeparateListAttenuator(t *testing.T) {
	if problems := latticeViolations(Attenuate, 200, 11); len(problems) > 0 {
		t.Fatalf("the real attenuator violates the lattice: %v", problems)
	}
	caught := latticeViolations(separateListAttenuate, 200, 11)
	if len(caught) == 0 {
		t.Fatal("the property suite did not catch the separate-list attenuator")
	}
	pairCaught := false
	for _, problem := range caught {
		if strings.HasPrefix(problem, "permissions:") {
			t.Logf("caught the separate-list attenuator: %s", problem)
			pairCaught = true
			break
		}
	}
	if !pairCaught {
		t.Fatalf("caught, but not on pair semantics: %v", caught)
	}
}

// budgetBlindAttenuate is the mutation control for the budget dimension: it
// ignores the parent's budgets, as if the dimension were not in the lattice.
func budgetBlindAttenuate(parent, child Constraints) (Constraints, error) {
	checked := parent
	checked.Budgets = nil
	out, err := Attenuate(checked, child)
	if err != nil {
		return Constraints{}, err
	}
	// The mutant behaves as if budgets were not a dimension: the child's
	// budgets pass through unchecked.
	out.Budgets = child.Budgets
	return out, nil
}

// TestMutationHarnessCatchesBudgetBlindAttenuator is the [A] negative control:
// for generated parents, a child that only widens a budget is rejected by the
// real meet, accepted by the budget-blind mutant, and caught by the
// independent oracle on the budget dimension specifically.
func TestMutationHarnessCatchesBudgetBlindAttenuator(t *testing.T) {
	r := rand.New(rand.NewSource(13))
	checked, caught := 0, 0
	for i := 0; i < 200; i++ {
		parent := randomConstraints(r)
		if len(parent.Budgets) == 0 {
			continue
		}
		// Isolate the budget dimension: every other dimension is legal and
		// identical in the child.
		parent.Depth = r.Intn(DefaultDepthCap + 1)
		widened := parent
		widened.Budgets = append([]BudgetRef(nil), parent.Budgets...)
		switch i % 3 {
		case 0: // raise a cap
			widened.Budgets[0].Cap.Amount++
		case 1: // remove a parent key
			widened.Budgets = widened.Budgets[:len(widened.Budgets)-1]
		case 2: // add a key over a capped ancestor
			widened.Budgets = append(widened.Budgets, BudgetRef{
				Key: parent.Budgets[0].Key + "/session",
				Cap: BudgetCap{Amount: parent.Budgets[0].Cap.Amount + 1, Unit: parent.Budgets[0].Cap.Unit}})
		}
		checked++
		if _, err := Attenuate(parent, widened); err == nil {
			t.Fatalf("the real meet accepted a widened budget: %+v over %+v",
				widened.Budgets, parent.Budgets)
		}
		result, err := budgetBlindAttenuate(parent, widened)
		if err != nil {
			t.Fatalf("the mutant rejected on another dimension: %v", err)
		}
		for _, problem := range below(result, parent) {
			if strings.HasPrefix(problem, "budgets:") {
				t.Logf("caught the budget-blind attenuator: %s", problem)
				caught++
				break
			}
		}
	}
	if checked == 0 {
		t.Fatal("the generator produced no parent with a budget")
	}
	if caught != checked {
		t.Fatalf("the oracle caught %d of %d widened budgets", caught, checked)
	}
}
