package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// provenanceDocsFromCompile reads the compiled artifacts back as the
// documents the provenance index is checked against.
func provenanceDocsFromCompile(t *testing.T, dir string) provenanceArtifacts {
	t.Helper()
	delegationData, err := os.ReadFile(filepath.Join(dir, "delegations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	line := strings.SplitN(strings.TrimSpace(string(delegationData)), "\n", 2)[0]
	var delegation map[string]any
	if err := json.Unmarshal([]byte(line), &delegation); err != nil {
		t.Fatal(err)
	}
	read := func(name string) map[string]any {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	return provenanceArtifacts{
		"delegations.jsonl": []any{delegation},
		"profile.json":      read("profile.json"),
		"mcp.json":          read("mcp.json"),
		"bundle.json":       read("bundle.json"),
	}
}

func TestCompiledBundleCarriesCompleteProvenance(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19999/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	docs := provenanceDocsFromCompile(t, out)
	rawIndex, ok := docs["bundle.json"].(map[string]any)["provenance_index"].(map[string]any)
	if !ok || len(rawIndex) == 0 {
		t.Fatal("bundle.json has no provenance_index")
	}
	index := ProvenanceIndex{}
	for key, value := range rawIndex {
		index[key] = stringValue(value)
	}
	mandateData, err := os.ReadFile(mandatePath)
	if err != nil {
		t.Fatal(err)
	}
	mandate, _, err := readMandateFile(mandatePath, mandateData)
	if err != nil {
		t.Fatal(err)
	}
	canonical, _, err := canonicalMandateDigest(&mandate)
	if err != nil {
		t.Fatal(err)
	}
	exemptions := provenanceExemptions(docs)
	if err := checkProvenance(index, exemptions, docs, canonical); err != nil {
		t.Fatalf("compiled provenance incomplete: %v", err)
	}
	// The profile is the canned ExampleProfile and the tools registry is an
	// operator input: every emitted element there is exempt (with a reason),
	// never indexed against a mandate clause it did not come from.
	for key := range AsMap(docs["profile.json"]) {
		if key == "stage_allowlist" {
			continue // mandate-derived when emitted
		}
		pointer := artifactPointer("profile.json", "/"+key)
		if exemptions[pointer] == "" {
			t.Errorf("profile element %s has no documented exemption", pointer)
		}
		if clause, ok := index[pointer]; ok {
			t.Errorf("profile element %s is indexed to %q but the profile is not mandate-derived", pointer, clause)
		}
	}
	tools := AsSlice(AsMap(docs["mcp.json"])["tools"])
	if len(tools) == 0 {
		t.Fatal("compiled mcp.json has no tools: the tool coverage check would be vacuous")
	}
	for i := range tools {
		pointer := artifactPointer("mcp.json", "/tools/"+strconv.Itoa(i))
		if exemptions[pointer] == "" {
			t.Errorf("tool mapping %s has no documented exemption", pointer)
		}
		if clause, ok := index[pointer]; ok {
			t.Errorf("tool mapping %s is indexed to %q but the registry is not mandate text", pointer, clause)
		}
	}
	// The fixture emits max, monthly sum_max and one cosign predicate; each
	// must name the clause that produced it.
	wantPredicates := []string{"/allow/caps/max_amount", "/allow/caps/monthly_spend_usd", "/require_approval/0"}
	for i, want := range wantPredicates {
		key := artifactPointer("delegations.jsonl", "/0/constraints/predicates/"+strconv.Itoa(i))
		if got := index[key]; got != want {
			t.Errorf("predicate %d provenance = %q, want %q", i, got, want)
		}
	}
	if got := index["delegations.jsonl#/0/constraints/permissions"]; got != "/allow/permissions" {
		t.Errorf("permissions provenance = %q", got)
	}
	if got := index["delegations.jsonl#/0/expires_at"]; got != "/expires_at" {
		t.Errorf("expiry provenance = %q", got)
	}
	if got := index["bundle.json#/approvals/0"]; got != "/require_approval/0" {
		t.Errorf("approval provenance = %q", got)
	}
	if got := index["bundle.json#/approver_registry"]; got != "/approver_registry" {
		t.Errorf("registry provenance = %q", got)
	}
}

func TestProvenanceRejectsOrphanedEnforcedElement(t *testing.T) {
	docs := provenanceArtifacts{
		"delegations.jsonl": []any{map[string]any{
			"constraints": map[string]any{
				"permissions": []any{map[string]any{"action": "get", "system": "db"}},
				"predicates": []any{
					map[string]any{"type": "max"},
					map[string]any{"type": "sum_max"},
				},
			},
			"expires_at": "2027-01-01T00:00:00Z",
		}},
	}
	mandate := map[string]any{
		"allow": map[string]any{
			"permissions": []any{map[string]any{"effect": "read", "action": "get", "system": "db"}},
			"caps":        map[string]any{"max_amount": map[string]any{"value": "5.00"}},
		},
		"expires_at": "2027-01-01T00:00:00Z",
	}
	index := ProvenanceIndex{
		"delegations.jsonl#/0/constraints/permissions":  "/allow/permissions",
		"delegations.jsonl#/0/constraints/predicates/0": "/allow/caps/max_amount",
		// predicate 1 is deliberately orphaned
		"delegations.jsonl#/0/expires_at": "/expires_at",
	}
	if err := checkProvenance(index, nil, docs, mandate); err == nil {
		t.Fatal("orphaned enforced artifact element accepted")
	}
}

// TestProvenanceRejectsEnforcedElementWithoutPointerOrExemption covers every
// enforced category the bundle emits beyond the delegation: an emitted element
// with neither a mandate pointer nor a documented exemption fails compilation
// (MD-E008). Lease policies and lifecycle rules are not emitted by today's
// compiler, which is exactly why the check reads the documents: the first one
// emitted without an account fails instead of shipping orphaned.
func TestProvenanceRejectsEnforcedElementWithoutPointerOrExemption(t *testing.T) {
	cases := map[string]provenanceArtifacts{
		"lease policy": {
			"bundle.json": map[string]any{"lease_policies": []any{map[string]any{"ttl": "5m"}}},
		},
		"lifecycle rule": {
			"bundle.json": map[string]any{"lifecycle_rules": []any{map[string]any{"recertify_every": "720h"}}},
		},
		"approval route": {
			"bundle.json": map[string]any{"approvals": []any{map[string]any{"system": "zendesk"}}},
		},
		"profile element": {
			"profile.json": map[string]any{"iss": "example-rp"},
		},
		"tool mapping": {
			"mcp.json": map[string]any{"tools": []any{map[string]any{"name": "lookup"}}},
		},
	}
	for name, docs := range cases {
		if err := checkProvenance(ProvenanceIndex{}, nil, docs, map[string]any{}); err == nil {
			t.Errorf("%s: enforced element with no pointer or exemption accepted", name)
		}
	}
}

func TestProvenanceRejectsNonExistentMandateClause(t *testing.T) {
	docs := provenanceArtifacts{
		"delegations.jsonl": []any{map[string]any{
			"constraints": map[string]any{
				"permissions": []any{map[string]any{"action": "get", "system": "db"}},
			},
			"expires_at": "2027-01-01T00:00:00Z",
		}},
	}
	mandate := map[string]any{
		"allow":      map[string]any{"permissions": []any{map[string]any{"effect": "read", "action": "get", "system": "db"}}},
		"expires_at": "2027-01-01T00:00:00Z",
	}
	index := ProvenanceIndex{
		"delegations.jsonl#/0/constraints/permissions": "/allow/nope",
		"delegations.jsonl#/0/expires_at":              "/expires_at",
	}
	if err := checkProvenance(index, nil, docs, mandate); err == nil {
		t.Fatal("pointer to a non-existent mandate clause accepted")
	}
}

func TestProvenanceRejectsUnattributedPredicate(t *testing.T) {
	mandate := v1MandateStruct(t, nil)
	constraints := map[string]any{
		"predicates": []any{
			map[string]any{"type": "eq", "path": "/attributes/x"},
		},
	}
	if _, err := buildProvenance(mandate, constraints, []string{""}, nil); err == nil {
		t.Fatal("predicate with no mandate source accepted")
	}
}

func TestProvenanceAttributesCapListAndEveryApproval(t *testing.T) {
	m := v1MandateStruct(t, map[string]any{
		"allow": map[string]any{
			"permissions": []any{map[string]any{"effect": "spend", "action": "buy", "system": "shop"}},
			"caps":        []any{map[string]any{"key": "support-agent/k1", "amount": 100, "unit": "USD"}},
		},
		"require_approval": []any{
			map[string]any{"system": "shop", "amount_above": map[string]any{"value": "5.00"}, "approver_role": "a"},
			map[string]any{"system": "shop", "amount_above": map[string]any{"value": "9.00"}, "approver_role": "b"},
		},
	})
	tools := []ToolMapping{{Name: "buy", Action: "buy", System: "shop", BudgetKey: "support-agent/k1", AllowedArgs: []string{"amount"}, Stage: StageSideEffect}}
	_, constraints, sources, budgetSources, err := mandateConstraints(m, tools)
	if err != nil {
		t.Fatal(err)
	}
	index, err := buildProvenance(m, constraints, sources, budgetSources)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/allow/caps/0", "/require_approval/0", "/require_approval/1"}
	for i, clause := range want {
		key := artifactPointer("delegations.jsonl", "/0/constraints/predicates/"+strconv.Itoa(i))
		if got := index[key]; got != clause {
			t.Errorf("predicate %d provenance = %q, want %q", i, got, clause)
		}
	}
	if got := index[artifactPointer("delegations.jsonl", "/0/constraints/budgets/0")]; got != "/allow/caps/0" {
		t.Errorf("budget provenance = %q, want /allow/caps/0", got)
	}
}

// TestProvenanceExemptsNonMandateDerivedArtifacts: profile and tool elements
// are enforced but not mandate-derived, so they are accounted for by an
// exemption carrying a reason, never by a fabricated pointer.
func TestProvenanceExemptsNonMandateDerivedArtifacts(t *testing.T) {
	docs := provenanceArtifacts{
		"profile.json": map[string]any{"iss": "example-rp", "max_chain_length": 3},
		"mcp.json": map[string]any{"tools": []any{
			map[string]any{"name": "lookup", "stage": "read"},
			map[string]any{"name": "buy", "stage": "side_effect"},
		}},
	}
	exemptions := provenanceExemptions(docs)
	if err := checkProvenance(ProvenanceIndex{}, exemptions, docs, map[string]any{}); err != nil {
		t.Fatalf("exempted elements rejected: %v", err)
	}
	for _, pointer := range requiredProvenance(docs) {
		if exemptions[pointer] == "" {
			t.Errorf("required element %s is not exempt", pointer)
		}
	}
}

// TestProvenanceExemptionRules: an exemption is exactly one account for one
// enforced element - it cannot be stale, doubled with a pointer, or reasonless.
func TestProvenanceExemptionRules(t *testing.T) {
	profile := provenanceArtifacts{"profile.json": map[string]any{"iss": "example-rp"}}
	cases := map[string]struct {
		docs       provenanceArtifacts
		index      ProvenanceIndex
		exemptions map[string]string
	}{
		"stale exemption": {
			docs:       provenanceArtifacts{},
			exemptions: map[string]string{"profile.json#/iss": "reason"},
		},
		"pointer and exemption": {
			docs:       profile,
			index:      ProvenanceIndex{"profile.json#/iss": "/purpose"},
			exemptions: map[string]string{"profile.json#/iss": "reason"},
		},
		"empty reason": {
			docs:       profile,
			exemptions: map[string]string{"profile.json#/iss": ""},
		},
	}
	for name, tc := range cases {
		if err := checkProvenance(tc.index, tc.exemptions, tc.docs, map[string]any{"purpose": "p"}); err == nil {
			t.Errorf("%s: accepted, want error", name)
		}
	}
}
