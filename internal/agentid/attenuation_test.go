package agentid

import (
	"errors"
	"strings"
	"testing"
)

func mustParseConstraints(t *testing.T, document map[string]any) Constraints {
	t.Helper()
	view, err := ParseConstraints(document)
	if err != nil {
		t.Fatalf("ParseConstraints(%v): %v", document, err)
	}
	return view
}

func attenuationCode(t *testing.T, err error) string {
	t.Helper()
	var att *AttenuationError
	if !errors.As(err, &att) {
		t.Fatalf("error %v is not an *AttenuationError", err)
	}
	return att.Code
}

func pair(action, system string) Permission { return Permission{Action: action, System: system} }

// TestAttenuatePermissionsAreExactPairs is the P2-R02 core: authority is a set
// of exact pairs, never the product of separate action and system lists.
func TestAttenuatePermissionsAreExactPairs(t *testing.T) {
	cases := []struct {
		name          string
		parent, child []Permission
		wantErr       bool
	}{
		{"equal pair", []Permission{pair("read", "prod-db")}, []Permission{pair("read", "prod-db")}, false},
		{"empty child is narrower", []Permission{pair("read", "prod-db")}, nil, false},
		{"subset", []Permission{pair("read", "prod-db"), pair("delete", "staging")},
			[]Permission{pair("delete", "staging")}, false},
		{"unknown pair", []Permission{pair("read", "prod-db")}, []Permission{pair("delete", "staging")}, true},
		// The historical cross-product widening: each component exists in the
		// parent, but never as this pair.
		{"cross product of two parent pairs",
			[]Permission{pair("read", "prod-db"), pair("delete", "staging")},
			[]Permission{pair("delete", "prod-db")}, true},
		{"empty parent grants nothing", nil, []Permission{pair("read", "prod-db")}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := Attenuate(Constraints{Permissions: tc.parent},
				Constraints{Permissions: tc.child})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("widening accepted: %v", result.Permissions)
				}
				if code := attenuationCode(t, err); code != AttenuationViolationCode {
					t.Fatalf("code = %q, want %q", code, AttenuationViolationCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("narrowing rejected: %v", err)
			}
		})
	}
}

// TestAttenuateR02AdversarialVector pins the spec's vector: (read, prod-db) +
// (delete, staging) must never yield (delete, prod-db).
func TestAttenuateR02AdversarialVector(t *testing.T) {
	parent := Constraints{Permissions: []Permission{pair("read", "prod-db")}}
	child := Constraints{Permissions: []Permission{pair("delete", "staging")}}
	result, err := Attenuate(parent, child)
	if err == nil {
		t.Fatalf("(read, prod-db) + (delete, staging) yielded %v", result.Permissions)
	}
	if hasPair(result.Permissions, pair("delete", "prod-db")) {
		t.Fatalf("cross-product pair leaked: %v", result.Permissions)
	}
}

func hasPair(pairs []Permission, want Permission) bool {
	for _, p := range pairs {
		if p == want {
			return true
		}
	}
	return false
}

// TestAttenuatePredicateDimensions is the P2-R03 rule table for predicates:
// the boundary case (equal) passes, narrower passes, wider fails.
func TestAttenuatePredicateDimensions(t *testing.T) {
	numeric := func(kind, value string) Atom {
		return Atom{Type: kind, Path: "/attributes/amount", Value: value}
	}
	inAtom := func(values ...any) Atom {
		return Atom{Type: "in", Path: "/attributes/region", Values: values}
	}
	window := func(start, end string) Atom {
		return Atom{Type: "window", Path: "/time", Boundary: WindowHalfOpen, Start: start, End: end}
	}
	cases := []struct {
		name    string
		parent  Atom
		child   Atom
		wantErr bool
	}{
		{"max equal", numeric("max", "50"), numeric("max", "50"), false},
		{"max narrower", numeric("max", "50"), numeric("max", "25"), false},
		{"max wider", numeric("max", "50"), numeric("max", "75"), true},
		{"min equal", numeric("min", "10"), numeric("min", "10"), false},
		{"min narrower", numeric("min", "10"), numeric("min", "15"), false},
		{"min wider", numeric("min", "10"), numeric("min", "5"), true},
		{"eq equal", numeric("eq", "7"), numeric("eq", "7"), false},
		{"eq different", numeric("eq", "7"), numeric("eq", "8"), true},
		{"in equal", inAtom("eu", "us"), inAtom("eu", "us"), false},
		{"in subset", inAtom("eu", "us"), inAtom("eu"), false},
		{"in superset", inAtom("eu"), inAtom("eu", "us"), true},
		{"window equal", window("2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"),
			window("2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"), false},
		{"window inside", window("2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"),
			window("2027-01-10T00:00:00Z", "2027-01-20T00:00:00Z"), false},
		{"window start earlier", window("2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"),
			window("2026-12-31T00:00:00Z", "2027-02-01T00:00:00Z"), true},
		{"window end later", window("2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"),
			window("2027-01-01T00:00:00Z", "2027-03-01T00:00:00Z"), true},
		{"window closed child at the parent end is wider", window("2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"),
			Atom{Type: "window", Path: "/time", Boundary: WindowClosed, Start: "2027-01-01T00:00:00Z", End: "2027-02-01T00:00:00Z"}, true},
		{"window closed child before the parent end is narrower", window("2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"),
			Atom{Type: "window", Path: "/time", Boundary: WindowClosed, Start: "2027-01-01T00:00:00Z", End: "2027-01-20T00:00:00Z"}, false},
		{"window half-open child under a closed parent is narrower", Atom{Type: "window", Path: "/time", Boundary: WindowClosed, Start: "2027-01-01T00:00:00Z", End: "2027-02-01T00:00:00Z"},
			window("2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"), false},
		{"window undeclared boundary cannot be ordered", window("2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"),
			Atom{Type: "window", Path: "/time", Start: "2027-01-01T00:00:00Z", End: "2027-02-01T00:00:00Z"}, true},
		{"cosign equal", numeric("cosign_above", "500"), numeric("cosign_above", "500"), false},
		{"cosign higher needs more approvals", numeric("cosign_above", "500"), numeric("cosign_above", "600"), false},
		{"cosign lower needs fewer approvals", numeric("cosign_above", "500"), numeric("cosign_above", "400"), true},
		{"sum_max equal", Atom{Type: "sum_max", Path: "/attributes/amount", Max: "100", Key: "b"},
			Atom{Type: "sum_max", Path: "/attributes/amount", Max: "100", Key: "b"}, false},
		{"sum_max narrower", Atom{Type: "sum_max", Path: "/attributes/amount", Max: "100", Key: "b"},
			Atom{Type: "sum_max", Path: "/attributes/amount", Max: "50", Key: "b"}, false},
		{"sum_max wider", Atom{Type: "sum_max", Path: "/attributes/amount", Max: "100", Key: "b"},
			Atom{Type: "sum_max", Path: "/attributes/amount", Max: "150", Key: "b"}, true},
		{"sum_max different key", Atom{Type: "sum_max", Path: "/attributes/amount", Max: "1", Key: "a"},
			Atom{Type: "sum_max", Path: "/attributes/amount", Max: "1", Key: "b"}, true},
		{"sum_max extended period", Atom{Type: "sum_max", Path: "/attributes/amount", Max: "100", Key: "b", PeriodSeconds: 30},
			Atom{Type: "sum_max", Path: "/attributes/amount", Max: "50", Key: "b", PeriodSeconds: 60}, true},
		{"sum_max dropped period is narrower",
			Atom{Type: "sum_max", Path: "/attributes/amount", Max: "100", Key: "b", PeriodSeconds: 30},
			Atom{Type: "sum_max", Path: "/attributes/amount", Max: "50", Key: "b"}, false},
		{"sum_max windowed child resets an all-time parent",
			Atom{Type: "sum_max", Path: "/attributes/amount", Max: "100", Key: "b"},
			Atom{Type: "sum_max", Path: "/attributes/amount", Max: "50", Key: "b", PeriodSeconds: 30}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Attenuate(Constraints{Predicates: []Atom{tc.parent}},
				Constraints{Predicates: []Atom{tc.child}})
			if tc.wantErr && err == nil {
				t.Fatalf("widening accepted")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("narrowing rejected: %v", err)
			}
		})
	}
}

// TestAttenuatePredicateMustBeCarried: a child that drops a parent predicate is
// unbounded on that dimension even though it has other predicates.
func TestAttenuatePredicateMustBeCarried(t *testing.T) {
	parent := Constraints{Predicates: []Atom{
		{Type: "max", Path: "/attributes/count", Value: "50"},
	}}
	child := Constraints{Predicates: []Atom{
		{Type: "in", Path: "/attributes/region", Values: []any{"eu"}},
	}}
	if _, err := Attenuate(parent, child); err == nil {
		t.Fatal("dropped parent predicate accepted")
	}
}

// TestAttenuatePredicateScopeCovered: an action-scoped child atom must cover
// every action the parent atom restricted.
func TestAttenuatePredicateScopeCovered(t *testing.T) {
	parent := Constraints{Predicates: []Atom{
		{Type: "max", Path: "/attributes/amount", Value: "50", Actions: []string{"a", "b"}},
	}}
	narrower := Constraints{Predicates: []Atom{
		{Type: "max", Path: "/attributes/amount", Value: "50", Actions: []string{"a", "b", "c"}},
	}}
	if _, err := Attenuate(parent, narrower); err != nil {
		t.Fatalf("covering scope rejected: %v", err)
	}
	partial := Constraints{Predicates: []Atom{
		{Type: "max", Path: "/attributes/amount", Value: "50", Actions: []string{"a"}},
	}}
	if _, err := Attenuate(parent, partial); err == nil {
		t.Fatal("partial scope accepted: action b is unbounded in the child")
	}
}

// TestAttenuateBudgetDimensions is the budget row of the P2-R03 table: a child
// may not raise a cap, change a unit or remove a parent key, and a child key
// added under a parent-capped path must respect every capped ancestor. A
// unit that cannot be compared (different or unregistered) is indeterminate,
// never allow (P2-R10).
func TestAttenuateBudgetDimensions(t *testing.T) {
	budget := func(key string, amount int64, unit string) BudgetRef {
		return BudgetRef{Key: key, Cap: BudgetCap{Amount: amount, Unit: unit}}
	}
	cases := []struct {
		name          string
		parent, child []BudgetRef
		wantCode      string // "" = accepted
	}{
		{"equal cap", []BudgetRef{budget("org/team", 1000, "USD")},
			[]BudgetRef{budget("org/team", 1000, "USD")}, ""},
		{"narrower cap", []BudgetRef{budget("org/team", 1000, "USD")},
			[]BudgetRef{budget("org/team", 500, "USD")}, ""},
		{"raised cap", []BudgetRef{budget("org/team", 1000, "USD")},
			[]BudgetRef{budget("org/team", 1500, "USD")}, AttenuationViolationCode},
		{"removed parent key", []BudgetRef{budget("org/team", 1000, "USD")},
			[]BudgetRef{budget("org/team/agent", 10, "USD")}, AttenuationViolationCode},
		{"changed unit", []BudgetRef{budget("org/team", 1000, "USD")},
			[]BudgetRef{budget("org/team", 500, "EUR")}, IndeterminateCode},
		{"unknown unit", []BudgetRef{budget("org/team", 1000, "bananas")},
			[]BudgetRef{budget("org/team", 500, "bananas")}, IndeterminateCode},
		{"child key below an ancestor cap", []BudgetRef{budget("org", 1000, "USD")},
			[]BudgetRef{budget("org", 1000, "USD"), budget("org/team", 500, "USD")}, ""},
		{"child key above an ancestor cap", []BudgetRef{budget("org", 1000, "USD")},
			[]BudgetRef{budget("org", 1000, "USD"), budget("org/team", 1500, "USD")}, AttenuationViolationCode},
		{"child key under an uncapped path", []BudgetRef{budget("org/other", 1000, "USD")},
			[]BudgetRef{budget("org/other", 1000, "USD"), budget("org/team/agent", 5000, "USD")}, ""},
		{"no parent budget", nil, []BudgetRef{budget("org", 10, "USD")}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Attenuate(Constraints{Budgets: tc.parent}, Constraints{Budgets: tc.child})
			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("narrowing rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("widening accepted")
			}
			if code := attenuationCode(t, err); code != tc.wantCode {
				t.Fatalf("code = %q, want %q (%v)", code, tc.wantCode, err)
			}
		})
	}
}

// TestAttenuateHopDimensions covers the non-predicate dimensions of P2-R03:
// obligations (superset), data classes (subset), expiry (min) and depth (cap),
// plus the existing audience and stage rules.
func TestAttenuateHopDimensions(t *testing.T) {
	now := "2029-01-01T00:00:00Z"
	later := "2030-01-01T00:00:00Z"
	earlier := "2028-01-01T00:00:00Z"
	owner := ApprovalObligation{ApproverRole: "owner", Dual: true}
	weakerOwner := ApprovalObligation{ApproverRole: "owner", Dual: false}
	security := ApprovalObligation{ApproverRole: "security"}

	cases := []struct {
		name          string
		parent, child Constraints
		wantErr       bool
	}{
		{"obligation equal", Constraints{Obligations: []ApprovalObligation{owner}},
			Constraints{Obligations: []ApprovalObligation{owner}}, false},
		{"obligation added", Constraints{Obligations: []ApprovalObligation{owner}},
			Constraints{Obligations: []ApprovalObligation{owner, security}}, false},
		{"obligation dropped", Constraints{Obligations: []ApprovalObligation{owner}},
			Constraints{Obligations: []ApprovalObligation{security}}, true},
		{"obligation downgraded", Constraints{Obligations: []ApprovalObligation{owner}},
			Constraints{Obligations: []ApprovalObligation{weakerOwner}}, true},
		{"no parent obligation", Constraints{},
			Constraints{Obligations: []ApprovalObligation{security}}, false},

		{"data class equal", Constraints{DataClasses: []string{"pii"}},
			Constraints{DataClasses: []string{"pii"}}, false},
		{"data class subset", Constraints{DataClasses: []string{"pii", "phi"}},
			Constraints{DataClasses: []string{"pii"}}, false},
		{"data class widened", Constraints{DataClasses: []string{"pii"}},
			Constraints{DataClasses: []string{"pii", "phi"}}, true},
		{"data class absent parent", Constraints{},
			Constraints{DataClasses: []string{"pii"}}, false},
		{"data class present-empty parent", Constraints{DataClasses: []string{}},
			Constraints{DataClasses: []string{"pii"}}, true},

		{"expiry equal", Constraints{ExpiresAt: now}, Constraints{ExpiresAt: now}, false},
		{"expiry shorter", Constraints{ExpiresAt: now}, Constraints{ExpiresAt: earlier}, false},
		{"expiry extended", Constraints{ExpiresAt: now}, Constraints{ExpiresAt: later}, true},
		{"expiry missing child", Constraints{ExpiresAt: now}, Constraints{}, true},

		{"depth at cap", Constraints{}, Constraints{Depth: DefaultDepthCap}, false},
		{"depth over cap", Constraints{}, Constraints{Depth: DefaultDepthCap + 1}, true},

		{"audience equal", Constraints{Audience: "rp1"}, Constraints{Audience: "rp1"}, false},
		{"audience changed", Constraints{Audience: "rp1"}, Constraints{Audience: "rp2"}, true},
		{"audience dropped", Constraints{Audience: "rp1"}, Constraints{}, true},
		{"audience added", Constraints{}, Constraints{Audience: "rp1"}, false},

		{"stage equal", Constraints{Stage: StageRead}, Constraints{Stage: StageRead}, false},
		{"stage narrower", Constraints{Stage: StageRead}, Constraints{Stage: StagePlan}, false},
		{"stage wider", Constraints{Stage: StageRead}, Constraints{Stage: StageWrite}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Attenuate(tc.parent, tc.child)
			if tc.wantErr && err == nil {
				t.Fatal("widening accepted")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("narrowing rejected: %v", err)
			}
		})
	}
}

// TestAttenuateUnknownDimensionAborts is P2-R04: the registry is keyed by the
// canonical kind, so an alias name aborts too.
func TestAttenuateUnknownDimensionAborts(t *testing.T) {
	for _, kind := range []string{"future_kind", "max_amount"} {
		_, err := Attenuate(Constraints{}, Constraints{Predicates: []Atom{
			{Type: kind, Path: "/attributes/amount", Value: "1"},
		}})
		if err == nil {
			t.Fatalf("unregistered kind %q accepted", kind)
		}
		if code := attenuationCode(t, err); code != UnknownDimensionCode {
			t.Fatalf("kind %q code = %q, want %q", kind, code, UnknownDimensionCode)
		}
	}
	// A parent atom of an unregistered kind aborts too.
	_, err := Attenuate(Constraints{Predicates: []Atom{
		{Type: "future_kind", Path: "/attributes/amount", Value: "1"},
	}}, Constraints{})
	if code := attenuationCode(t, err); code != UnknownDimensionCode {
		t.Fatalf("parent kind code = %q, want %q", code, UnknownDimensionCode)
	}
	// The document path classifies an alias as unknown_dimension, not as a
	// generic malformed constraint.
	_, err = ParseConstraints(map[string]any{"predicates": []any{
		map[string]any{"type": "max_amount", "value": "1"},
	}})
	if err == nil || attenuationCode(t, err) != UnknownDimensionCode {
		t.Fatalf("document alias = %v, want unknown_dimension", err)
	}
}

// TestEveryRegisteredPredicateKindHasARule keeps the parse registry and the
// attenuation registry exhaustive together (P2-R04, AT5).
func TestEveryRegisteredPredicateKindHasARule(t *testing.T) {
	for kind := range predicateTypes {
		if _, ok := predicateAttenuation[kind]; !ok {
			t.Errorf("predicate kind %q is registered for parsing but has no attenuation rule", kind)
		}
	}
	for kind := range predicateAttenuation {
		if !predicateTypes[kind] {
			t.Errorf("attenuation rule %q has no registered predicate kind", kind)
		}
	}
}

// TestAttenuateIndeterminate is P2-R07/R10: a malformed bound, a unit mismatch
// or an integer overflow is neither a pass nor a plain violation - it is
// indeterminate, and indeterminate never allows.
func TestAttenuateIndeterminate(t *testing.T) {
	cases := []struct {
		name          string
		parent, child Atom
	}{
		{"malformed child bound", Atom{Type: "max", Path: "/attributes/amount", Value: "50"},
			Atom{Type: "max", Path: "/attributes/amount", Value: "not-a-number"}},
		{"malformed parent bound", Atom{Type: "max", Path: "/attributes/amount", Value: "?"},
			Atom{Type: "max", Path: "/attributes/amount", Value: "5"}},
		{"unit mismatch", Atom{Type: "max", Path: "/attributes/amount", Value: "10", Unit: "USD"},
			Atom{Type: "max", Path: "/attributes/amount", Value: "5", Unit: "EUR"}},
		{"unit dropped", Atom{Type: "max", Path: "/attributes/amount", Value: "10", Unit: "USD"},
			Atom{Type: "max", Path: "/attributes/amount", Value: "5"}},
		{"integer overflow", Atom{Type: "max", Path: "/attributes/amount", Value: "9223372036854775807"},
			Atom{Type: "max", Path: "/attributes/amount", Value: "9223372036854775808"}},
		{"overflow while aligning scales", Atom{Type: "max", Path: "/attributes/amount", Value: "1000000000000000000"},
			Atom{Type: "max", Path: "/attributes/amount", Value: "0.1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Attenuate(Constraints{Predicates: []Atom{tc.parent}},
				Constraints{Predicates: []Atom{tc.child}})
			if err == nil {
				t.Fatal("indeterminate comparison accepted")
			}
			if !IsIndeterminate(err) {
				t.Fatalf("error %v is not indeterminate", err)
			}
			if code := attenuationCode(t, err); code != IndeterminateCode {
				t.Fatalf("code = %q, want %q", code, IndeterminateCode)
			}
			// The compatibility facade surfaces it (non-empty = blocked).
			if message := AttenuationViolation(tc.child.predicateDocumentForTest(), tc.parent.predicateDocumentForTest()); message == "" {
				t.Fatal("AttenuationViolation reported no problem")
			}
			// The validation outcome is indeterminate, never valid.
			if outcome := attenuationValidationResult(err).Outcome; outcome != "indeterminate" {
				t.Fatalf("outcome = %q, want indeterminate", outcome)
			}
		})
	}
}

func (a Atom) predicateDocumentForTest() map[string]any {
	out := map[string]any{"type": a.Type, "path": a.Path}
	if a.Value != "" {
		out["value"] = a.Value
	}
	if a.Max != "" {
		out["max"] = a.Max
	}
	if a.Key != "" {
		out["key"] = a.Key
	}
	if a.Unit != "" {
		out["unit"] = a.Unit
	}
	if a.Values != nil {
		out["values"] = a.Values
	}
	if a.Start != "" {
		out["start"] = a.Start
	}
	if a.End != "" {
		out["end"] = a.End
	}
	if a.PeriodSeconds != 0 {
		out["period_seconds"] = a.PeriodSeconds
	}
	return map[string]any{"predicates": []any{out}}
}

// TestAttenuateMinorUnitArithmeticIsExact is P2-R10: comparison is exact at the
// int64 boundary (a float64 comparison cannot tell these apart).
func TestAttenuateMinorUnitArithmeticIsExact(t *testing.T) {
	maxAtom := func(value string) Atom { return Atom{Type: "max", Path: "/attributes/amount", Value: value} }
	// 2^53 and 2^53+1 are the same float64.
	if _, err := Attenuate(Constraints{Predicates: []Atom{maxAtom("9007199254740993")}},
		Constraints{Predicates: []Atom{maxAtom("9007199254740994")}}); err == nil {
		t.Fatal("float-equal but wider bound accepted")
	}
	if _, err := Attenuate(Constraints{Predicates: []Atom{maxAtom("9007199254740993")}},
		Constraints{Predicates: []Atom{maxAtom("9007199254740992")}}); err != nil {
		t.Fatalf("exact narrower bound rejected: %v", err)
	}
	// Equal value at different scales.
	if _, err := Attenuate(Constraints{Predicates: []Atom{maxAtom("0.30")}},
		Constraints{Predicates: []Atom{maxAtom("0.3")}}); err != nil {
		t.Fatalf("0.3 <= 0.30 rejected: %v", err)
	}
}

// TestParseConstraintsDimensions proves the typed view keeps the wire document
// and parses every lattice dimension, refusing malformed values.
func TestParseConstraintsDimensions(t *testing.T) {
	document := map[string]any{
		"permissions": []any{map[string]any{"action": "read", "system": "prod-db"}},
		"predicates": []any{
			map[string]any{"type": "max", "path": "/attributes/amount", "value": "50"},
			map[string]any{"type": "sum_max", "path": "/attributes/amount", "max": "100", "key": "b", "period_seconds": 30},
		},
		"aud":          "rp1",
		"stage":        StageRead,
		"obligations":  []any{map[string]any{"approver_role": "owner", "dual": true, "reason": "spend"}},
		"data_classes": []any{"pii"},
		"budgets": []any{
			map[string]any{"key": "org/team", "cap": map[string]any{"amount": 1000, "unit": "USD"}},
		},
	}
	view := mustParseConstraints(t, document)
	if len(view.Permissions) != 1 || view.Permissions[0] != pair("read", "prod-db") {
		t.Fatalf("permissions = %v", view.Permissions)
	}
	if len(view.Predicates) != 2 || view.Predicates[0].Type != "max" || view.Predicates[1].PeriodSeconds != 30 {
		t.Fatalf("predicates = %v", view.Predicates)
	}
	if view.Audience != "rp1" || view.Stage != StageRead {
		t.Fatalf("aud/stage = %q/%q", view.Audience, view.Stage)
	}
	if len(view.Obligations) != 1 || !view.Obligations[0].Dual || view.Obligations[0].ApproverRole != "owner" {
		t.Fatalf("obligations = %v", view.Obligations)
	}
	if len(view.DataClasses) != 1 || view.DataClasses[0] != "pii" {
		t.Fatalf("data classes = %v", view.DataClasses)
	}
	if len(view.Budgets) != 1 || view.Budgets[0].Key != "org/team" ||
		view.Budgets[0].Cap != (BudgetCap{Amount: 1000, Unit: "USD"}) {
		t.Fatalf("budgets = %v", view.Budgets)
	}
	if view.Document == nil {
		t.Fatal("the wire document was not kept")
	}

	malformed := []struct {
		name     string
		document map[string]any
	}{
		{"nil document", nil},
		{"permission without system", map[string]any{"permissions": []any{map[string]any{"action": "read"}}}},
		{"permission not an object", map[string]any{"permissions": []any{"read"}}},
		{"predicate without values", map[string]any{"predicates": []any{map[string]any{"type": "in", "path": "/x"}}}},
		{"bad max value", map[string]any{"predicates": []any{map[string]any{"type": "max", "value": "abc"}}}},
		{"obligation without role", map[string]any{"obligations": []any{map[string]any{"dual": true}}}},
		{"data class not a string", map[string]any{"data_classes": []any{7}}},
		{"aud not a string", map[string]any{"aud": []any{"rp1"}}},
		{"unknown stage", map[string]any{"stage": "telepathy"}},
		{"budgets not a list", map[string]any{"budgets": "org/team"}},
		{"budget without a cap", map[string]any{"budgets": []any{map[string]any{"key": "org"}}}},
		{"budget negative amount", map[string]any{"budgets": []any{
			map[string]any{"key": "org", "cap": map[string]any{"amount": -1, "unit": "USD"}}}}},
		{"budget without a unit", map[string]any{"budgets": []any{
			map[string]any{"key": "org", "cap": map[string]any{"amount": 1}}}}},
		{"budget invalid key", map[string]any{"budgets": []any{
			map[string]any{"key": "org//team", "cap": map[string]any{"amount": 1, "unit": "USD"}}}}},
		{"budget duplicate key", map[string]any{"budgets": []any{
			map[string]any{"key": "org", "cap": map[string]any{"amount": 1, "unit": "USD"}},
			map[string]any{"key": "org", "cap": map[string]any{"amount": 2, "unit": "USD"}}}}},
	}
	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConstraints(tc.document)
			if err == nil {
				t.Fatal("malformed constraints accepted")
			}
			if !IsIndeterminate(err) {
				t.Fatalf("error %v is not indeterminate", err)
			}
		})
	}
}

// TestCreateDelegationAttenuatesThroughTheLattice proves the issuance path is
// the lattice: dimensions the old ad-hoc check ignored are now refused at
// creation, and narrowing is still accepted.
func TestCreateDelegationAttenuatesThroughTheLattice(t *testing.T) {
	signer, _ := newSigner(t, "lattice_issuance")
	subject := map[string]any{"type": "human", "id": "usr"}
	parentConstraints := map[string]any{
		"permissions":  []any{map[string]any{"action": "a", "system": "s"}},
		"obligations":  []any{map[string]any{"approver_role": "owner", "dual": true}},
		"data_classes": []any{"pii"},
	}
	parent, err := CreateDelegation(nil, subject, "agent", parentConstraints,
		"2029-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name        string
		constraints map[string]any
		expiresAt   string
		wantErr     bool
	}{
		{"narrowing accepted", map[string]any{
			"permissions":  []any{map[string]any{"action": "a", "system": "s"}},
			"obligations":  []any{map[string]any{"approver_role": "owner", "dual": true}, map[string]any{"approver_role": "security"}},
			"data_classes": []any{},
		}, "2028-01-01T00:00:00Z", false},
		{"obligation dropped", map[string]any{
			"permissions": []any{map[string]any{"action": "a", "system": "s"}},
		}, "2029-01-01T00:00:00Z", true},
		{"data class widened", map[string]any{
			"permissions":  []any{map[string]any{"action": "a", "system": "s"}},
			"obligations":  []any{map[string]any{"approver_role": "owner", "dual": true}},
			"data_classes": []any{"pii", "phi"},
		}, "2029-01-01T00:00:00Z", true},
		{"expiry extended", map[string]any{
			"permissions":  []any{map[string]any{"action": "a", "system": "s"}},
			"obligations":  []any{map[string]any{"approver_role": "owner", "dual": true}},
			"data_classes": []any{"pii"},
		}, "2030-01-01T00:00:00Z", true},
		{"permission widened", map[string]any{
			"permissions":  []any{map[string]any{"action": "a", "system": "other"}},
			"obligations":  []any{map[string]any{"approver_role": "owner", "dual": true}},
			"data_classes": []any{"pii"},
		}, "2029-01-01T00:00:00Z", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CreateDelegation(nil, subject, "child", tc.constraints, tc.expiresAt,
				DelegationOptions{Signer: signer, NoPQ: true, Parent: &parent})
			if tc.wantErr && err == nil {
				t.Fatal("widening accepted at issuance")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("narrowing rejected at issuance: %v", err)
			}
		})
	}
}

// TestCreateDelegationEnforcesDepthCap is the depth dimension of P2-R03 at the
// one issuance constructor.
func TestCreateDelegationEnforcesDepthCap(t *testing.T) {
	signer, _ := newSigner(t, "depth_issuance")
	subject := map[string]any{"type": "human", "id": "usr"}
	constraints := testConstraints()
	hop, err := CreateDelegation(nil, subject, "hop0", constraints,
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	for depth := 2; depth <= DefaultDepthCap; depth++ {
		hop, err = CreateDelegation(nil, subject, "hop", constraints,
			"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true, Parent: &hop})
		if err != nil {
			t.Fatalf("hop %d rejected: %v", depth, err)
		}
	}
	if _, err := CreateDelegation(nil, subject, "hop", constraints,
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true, Parent: &hop}); err == nil {
		t.Fatalf("hop %d accepted past the cap", DefaultDepthCap+1)
	} else if !strings.Contains(err.Error(), "depth") {
		t.Fatalf("error does not name depth: %v", err)
	}
}
