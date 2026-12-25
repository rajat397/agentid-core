package agentid

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// This file lifts the P2-R11 suite from hand-built Constraints to whole
// mandates: a full v1 mandate (every required field, random grants, caps,
// windows, approvals, deny clauses, stage ceiling, data classes) is generated,
// compiled through the real compiler, and the attenuation lattice is walked
// hop by hop from the compiled root. The mutation harness proves the suite
// catches the historical separate-list intersection at this level too, and
// the dimension registry reports a mandate dimension with no generator
// instead of skipping it.

// mandateFragment is one dimension's contribution to a generated mandate.
// Top-level fields and allow-block fields are merged into the base mandate.
type mandateFragment struct {
	topLevel map[string]any
	allow    map[string]any
}

func mergeMandateFragment(m map[string]any, fragment mandateFragment) {
	for key, value := range fragment.topLevel {
		m[key] = value
	}
	if len(fragment.allow) == 0 {
		return
	}
	allow := AsMap(m["allow"])
	if allow == nil {
		allow = map[string]any{}
		m["allow"] = allow
	}
	for key, value := range fragment.allow {
		allow[key] = value
	}
}

// mandateDimensionGenerators is the live generator registry of the full
// mandate property suite. randomMandate applies every entry, so a registered
// dimension with no generator is reported by
// TestEveryMandateDimensionHasAGenerator, never silently skipped (P2-R11).
// The keys are the lattice dimension names (attenuation.go) a mandate can
// express, plus the mandate-only fields the compile validates.
var mandateDimensionGenerators = map[string]func(*rand.Rand) mandateFragment{
	"permissions":  generateMandateGrants,
	"predicates":   generateMandateApprovals,
	"budgets":      generateMandateCaps,
	"data_classes": generateMandateDataClasses,
	"stage":        generateMandateStageCeiling,
	"expiry":       generateMandateExpiry,
	"deny":         generateMandateDeny,
	"windows":      generateMandateWindows,
}

// latticeDimensions is the dimension surface Attenuate compares
// (attenuation.go), named as below() reports them plus aud and stage.
var latticeDimensions = []string{
	"aud", "budgets", "data_classes", "depth", "expiry",
	"obligations", "permissions", "predicates", "stage",
}

// mandateHopOnlyDimensions classifies the lattice dimensions a mandate cannot
// express on the compiled root hop. Every other lattice dimension needs a
// mandate-level generator.
var mandateHopOnlyDimensions = map[string]string{
	"aud":         "the mandate schema has no audience pin; aud is a hop field",
	"obligations": "mandate approvals compile to cosign predicates, never obligations",
	"depth":       "depth is a delegation field set at issuance, not a mandate field",
}

// mandateOnlyDimensions are mandate fields the property suite must generate
// even though they are validated rather than projected into the hop.
var mandateOnlyDimensions = []string{"deny", "windows"}

var (
	mandateGrantPool = []Grant{
		{Effect: "read", Action: "read", System: "prod-db"},
		{Effect: "write", Action: "write", System: "staging"},
		{Effect: "spend", Action: "refund", System: "zendesk"},
		{Effect: "delete", Action: "delete", System: "dev"},
	}
	mandateSystemPool = []string{"prod-db", "staging", "zendesk", "dev"}
	mandateUnitPool   = []string{"USD", "EUR", "GBP"}
)

// generateMandateGrants always includes two grants with distinct actions and
// systems, so a crossed request (one parent action, another parent system)
// always exists for the separate-list mutation harness.
func generateMandateGrants(r *rand.Rand) mandateFragment {
	grants := []any{
		map[string]any{"effect": "read", "action": "read", "system": "prod-db"},
		map[string]any{"effect": "write", "action": "write", "system": "staging"},
	}
	seen := map[string]bool{"read|prod-db": true, "write|staging": true}
	for i := 0; i < r.Intn(3); i++ {
		grant := randomChoice(r, mandateGrantPool)
		key := grant.Action + "|" + grant.System
		if seen[key] {
			continue
		}
		seen[key] = true
		grants = append(grants, map[string]any{
			"effect": grant.Effect, "action": grant.Action, "system": grant.System})
	}
	return mandateFragment{
		topLevel: map[string]any{"agent_id": "prop-agent"},
		allow:    map[string]any{"permissions": grants},
	}
}

// generateMandateApprovals feeds the predicates dimension: an amount-bearing
// rule compiles to a cosign_above predicate when a granted tool takes amount.
func generateMandateApprovals(r *rand.Rand) mandateFragment {
	rules := []any{}
	for i := 0; i < r.Intn(3); i++ {
		rule := map[string]any{"approver_role": randomChoice(r, []string{"owner", "security", "finance"})}
		// v1 require_approval entries are strictly decoded: system, effect,
		// amount_above, approver_role and dual only (no action).
		// The guaranteed grants (prod-db, staging) always have tools.
		rule["system"] = randomChoice(r, []string{"prod-db", "staging"})
		if r.Intn(2) == 0 {
			rule["effect"] = randomChoice(r, []string{"read", "write", "spend"})
		}
		// P5-A: compile refuses approval rules with no amount threshold rather
		// than silently dropping them, so generated mandates always carry one.
		rule["amount_above"] = map[string]any{
			"value":    fmt.Sprintf("%d.00", r.Intn(500)),
			"currency": "USD",
		}
		rules = append(rules, rule)
	}
	return mandateFragment{topLevel: map[string]any{"require_approval": rules}}
}

// generateMandateCaps feeds the budgets dimension (and the max/sum_max
// predicates): a v1 caps list, the legacy money object, or neither.
func generateMandateCaps(r *rand.Rand) mandateFragment {
	switch r.Intn(3) {
	case 0:
		return mandateFragment{}
	case 1:
		caps := []any{}
		for i := 0; i < 1+r.Intn(2); i++ {
			caps = append(caps, map[string]any{
				"key":    fmt.Sprintf("prop-agent/budget-%d", i),
				"amount": int64(r.Intn(100000)),
				"unit":   randomChoice(r, mandateUnitPool),
			})
		}
		return mandateFragment{allow: map[string]any{"caps": caps}}
	default:
		caps := map[string]any{}
		if r.Intn(2) == 0 {
			caps["max_amount"] = map[string]any{
				"value": fmt.Sprintf("%d.00", r.Intn(1000)), "currency": "USD"}
		}
		if r.Intn(2) == 0 {
			caps["monthly_spend_usd"] = fmt.Sprintf("%d.00", r.Intn(1000))
		}
		if len(caps) == 0 {
			return mandateFragment{}
		}
		return mandateFragment{allow: map[string]any{"caps": caps}}
	}
}

func generateMandateWindows(r *rand.Rand) mandateFragment {
	var windows []any
	for i := 0; i < r.Intn(3); i++ {
		start := windowBase.Add(time.Duration(r.Intn(2000)) * time.Hour)
		end := start.Add(time.Duration(1+r.Intn(500)) * time.Hour)
		windows = append(windows, map[string]any{
			"from": start.Format(timeLayout), "until": end.Format(timeLayout), "tz": "UTC"})
	}
	if windows == nil {
		return mandateFragment{}
	}
	return mandateFragment{allow: map[string]any{"windows": windows}}
}

// generateMandateDeny adds deny clauses that never strip both guaranteed
// grants, so the compiled root always keeps a crossable pair.
func generateMandateDeny(r *rand.Rand) mandateFragment {
	clauses := []any{}
	for i := 0; i < r.Intn(2); i++ {
		switch r.Intn(3) {
		case 0:
			clauses = append(clauses, map[string]any{"action": "delete"})
		case 1:
			clauses = append(clauses, map[string]any{"system": "dev"})
		default:
			clauses = append(clauses, map[string]any{"action": "audit", "system": "dev"})
		}
	}
	return mandateFragment{topLevel: map[string]any{"deny": clauses}}
}

func generateMandateStageCeiling(r *rand.Rand) mandateFragment {
	return mandateFragment{topLevel: map[string]any{
		"stage_ceiling": randomChoice(r, []string{"read", "plan", "side_effect"})}}
}

func generateMandateDataClasses(r *rand.Rand) mandateFragment {
	classes := []any{}
	for _, class := range []string{"public", "pii", "phi", "financial"} {
		if r.Intn(2) == 0 {
			classes = append(classes, class)
		}
	}
	return mandateFragment{topLevel: map[string]any{"data_classes": classes}}
}

func generateMandateExpiry(r *rand.Rand) mandateFragment {
	start := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	return mandateFragment{topLevel: map[string]any{
		"expires_at": start.Add(time.Duration(r.Intn(2000)) * time.Hour).Format(timeLayout)}}
}

// randomMandate applies every registered dimension generator to the shared
// valid v1 base and derives one tool per grant from the result.
func randomMandate(r *rand.Rand) (map[string]any, []any) {
	m := validV1Mandate()
	names := make([]string, 0, len(mandateDimensionGenerators))
	for name := range mandateDimensionGenerators {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		mergeMandateFragment(m, mandateDimensionGenerators[name](r))
	}
	return m, toolsForGeneratedMandate(r, m)
}

// toolsForGeneratedMandate maps every grant to one tool. tool_0 always takes
// an amount argument, so caps and amount-bearing approvals compile to
// predicates, and it carries the first list-cap key when one exists (an
// explicit key must live under the agent id, which the generated caps do).
func toolsForGeneratedMandate(r *rand.Rand, m map[string]any) []any {
	allow := AsMap(m["allow"])
	grants := AsSlice(allow["permissions"])
	var capKeys []string
	if list, ok := allow["caps"].([]any); ok {
		for _, raw := range list {
			capKeys = append(capKeys, stringField(AsMap(raw), "key"))
		}
	}
	tools := []any{}
	for i, raw := range grants {
		grant := AsMap(raw)
		// P5-A: approval rules must match an amount-bearing allowed tool, so
		// every generated tool accepts `amount`.
		args := []string{"thing_id", "amount"}
		tool := map[string]any{
			"name":              fmt.Sprintf("tool_%d", i),
			"action":            stringField(grant, "action"),
			"system":            stringField(grant, "system"),
			"resource_type":     "thing",
			"resource_id_field": "thing_id",
			"allowed_args":      args,
			"stage":             randomChoice(r, []string{"read", "plan", "side_effect"}),
			"provenance":        "trusted",
			"credential_env":    "PROP_TOKEN",
			"downstream_url":    "http://127.0.0.1:19999/",
			"downstream_method": "POST",
		}
		if i == 0 && len(capKeys) > 0 {
			tool["budget_key"] = capKeys[0]
		}
		tools = append(tools, tool)
	}
	return tools
}

// compileGeneratedMandate generates a full mandate, compiles it through the
// real compiler, and returns the root hop's lattice view plus the mandate's
// exact granted pairs. The stage ceiling and data classes are taken from the
// mandate because the compiler does not project them into the hop yet (P1-V
// "not done"); every other dimension is what the compiler actually emitted.
func compileGeneratedMandate(t *testing.T, r *rand.Rand) (Constraints, map[Permission]bool) {
	t.Helper()
	mandate, tools := randomMandate(r)
	mandateData, err := json.Marshal(mandate)
	if err != nil {
		t.Fatal(err)
	}
	toolsData, err := json.Marshal(tools)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mandatePath := filepath.Join(dir, "mandate.json")
	toolsPath := filepath.Join(dir, "tools.json")
	if err := os.WriteFile(mandatePath, mandateData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolsPath, toolsData, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if _, _, err := CompileMandate(mandatePath, toolsPath, out); err != nil {
		t.Fatalf("generated mandate failed to compile: %v\nmandate: %s\ntools: %s",
			err, mandateData, toolsData)
	}
	delegation := readCompiledDelegation(t, out)
	view, err := ParseConstraints(AsMap(delegation["constraints"]))
	if err != nil {
		t.Fatalf("compiled constraints do not parse: %v", err)
	}
	view.ExpiresAt = stringField(delegation, "expires_at")
	view.Stage = stringField(mandate, "stage_ceiling")
	view.DataClasses = []string{}
	for _, class := range AsSlice(mandate["data_classes"]) {
		view.DataClasses = append(view.DataClasses, fmt.Sprint(class))
	}
	granted := map[Permission]bool{}
	for _, raw := range AsSlice(AsMap(mandate["allow"])["permissions"]) {
		grant := AsMap(raw)
		granted[Permission{Action: stringField(grant, "action"),
			System: stringField(grant, "system")}] = true
	}
	return view, granted
}

// mandateChainViolations compiles generated mandates and walks a narrowing
// chain from each compiled root: every hop must be accepted by the meet and
// must stay below its parent under the independent oracle. It also checks the
// root's exact-pair projection: no compiled permission may be a pair the
// mandate never granted.
func mandateChainViolations(t *testing.T,
	attenuate func(Constraints, Constraints) (Constraints, error), cases int, seed int64) []string {
	t.Helper()
	r := rand.New(rand.NewSource(seed))
	var problems []string
	for i := 0; i < cases; i++ {
		root, granted := compileGeneratedMandate(t, r)
		for _, permission := range root.Permissions {
			if !granted[permission] {
				problems = append(problems, fmt.Sprintf(
					"case %d: compiled pair (%s, %s) is not a mandate grant",
					i, permission.Action, permission.System))
			}
		}
		parent := root
		hops := 1 + r.Intn(DefaultDepthCap)
		for hop := 0; hop < hops; hop++ {
			child := narrowConstraints(r, parent)
			result, err := attenuate(parent, child)
			if err != nil {
				problems = append(problems, fmt.Sprintf(
					"case %d hop %d: narrowed child rejected: %v", i, hop, err))
				break
			}
			for _, problem := range below(result, parent) {
				problems = append(problems, fmt.Sprintf("case %d hop %d: %s", i, hop, problem))
			}
			parent = result
		}
	}
	return problems
}

// TestMandateChainLatticeProperty is the P2-R11 positive property over whole
// mandates: child ⊑ parent at every hop of a chain rooted in a compiled
// mandate. Its mutation control runs the same property against the historical
// separate-list mutant and requires it to be caught on the permissions
// dimension.
func TestMandateChainLatticeProperty(t *testing.T) {
	if problems := mandateChainViolations(t, Attenuate, 20, 31); len(problems) > 0 {
		t.Fatalf("mandate chain lattice violated (%d problems), first: %s",
			len(problems), problems[0])
	}
	caught := mandateChainViolations(t, separateListAttenuate, 20, 31)
	if len(caught) == 0 {
		t.Fatal("the mandate chain property did not catch the separate-list mutant")
	}
	for _, problem := range caught {
		if strings.Contains(problem, "permissions:") {
			t.Logf("caught the separate-list mutant: %s", problem)
			return
		}
	}
	t.Fatalf("caught, but not on pair semantics: %v", caught)
}

// crossedPermission finds two parent pairs with distinct actions and systems
// and returns their cross (p.action, q.system), which no parent pair grants.
func crossedPermission(r *rand.Rand, parent []Permission) (Permission, bool) {
	granted := make(map[Permission]bool, len(parent))
	for _, permission := range parent {
		granted[permission] = true
	}
	if len(parent) == 0 {
		return Permission{}, false
	}
	start := r.Intn(len(parent))
	for i := 0; i < len(parent); i++ {
		p := parent[(start+i)%len(parent)]
		for j := 0; j < len(parent); j++ {
			q := parent[(start+j)%len(parent)]
			crossed := Permission{Action: p.Action, System: q.System}
			if p.Action != q.Action && p.System != q.System && !granted[crossed] {
				return crossed, true
			}
		}
	}
	return Permission{}, false
}

// TestMutationHarnessCatchesSeparateListAtMandateLevel is P2-R11's negative
// control at mandate level: for a compiled mandate root, a request for a
// crossed pair is rejected by the real meet, accepted by the historical
// separate-list mutant (actions ∩ actions, systems ∩ systems), and the
// oracle catches the mutant's pair on the permissions dimension.
func TestMutationHarnessCatchesSeparateListAtMandateLevel(t *testing.T) {
	r := rand.New(rand.NewSource(23))
	checked, caught := 0, 0
	for i := 0; i < 30; i++ {
		root, _ := compileGeneratedMandate(t, r)
		crossed, ok := crossedPermission(r, root.Permissions)
		if !ok {
			continue
		}
		child := narrowConstraints(r, root)
		child.Permissions = []Permission{crossed}
		if _, err := Attenuate(root, child); err == nil {
			t.Fatalf("the real meet accepted the crossed pair (%s, %s); parent pairs: %v",
				crossed.Action, crossed.System, root.Permissions)
		}
		result, err := separateListAttenuate(root, child)
		if err != nil {
			t.Fatalf("the mutant rejected on another dimension: %v", err)
		}
		yielded := false
		for _, permission := range result.Permissions {
			if permission == crossed {
				yielded = true
			}
		}
		if !yielded {
			t.Fatalf("the mutant did not yield the crossed pair (%s, %s): %v",
				crossed.Action, crossed.System, result.Permissions)
		}
		checked++
		pairCaught := false
		for _, problem := range below(result, root) {
			if strings.HasPrefix(problem, "permissions:") {
				t.Logf("caught the mandate-level separate-list attenuator: %s", problem)
				pairCaught = true
				break
			}
		}
		if !pairCaught {
			t.Fatalf("the oracle did not catch the crossed pair (%s, %s)",
				crossed.Action, crossed.System)
		}
		caught++
	}
	if checked == 0 {
		t.Fatal("no generated mandate produced a pair the separate-list mutant could cross")
	}
	if caught != checked {
		t.Fatalf("the oracle caught %d of %d crossed pairs", caught, checked)
	}
}

// TestEveryMandateDimensionHasAGenerator classifies every lattice dimension:
// generated at mandate level, or hop-only with a reason. A dimension with
// neither is reported uncovered and fails, never silently skipped (P2-R11).
func TestEveryMandateDimensionHasAGenerator(t *testing.T) {
	var uncovered []string
	for _, dimension := range latticeDimensions {
		if reason, hopOnly := mandateHopOnlyDimensions[dimension]; hopOnly {
			t.Logf("dimension %q is hop-only (%s); it is covered by the constraints-level generators",
				dimension, reason)
			continue
		}
		if _, ok := mandateDimensionGenerators[dimension]; !ok {
			uncovered = append(uncovered, dimension)
		}
	}
	for _, dimension := range mandateOnlyDimensions {
		if _, ok := mandateDimensionGenerators[dimension]; !ok {
			uncovered = append(uncovered, dimension)
		}
	}
	sort.Strings(uncovered)
	for _, dimension := range uncovered {
		t.Logf("UNCOVERED dimension %q: registered at mandate level but has no property generator",
			dimension)
	}
	if len(uncovered) > 0 {
		t.Fatalf("mandate dimensions without a generator (reported, not skipped): %v", uncovered)
	}
}
