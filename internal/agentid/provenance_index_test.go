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
	if err := checkProvenanceIndex(index, requiredProvenance(docs), docs, canonical); err != nil {
		t.Fatalf("compiled provenance incomplete: %v", err)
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
	if err := checkProvenanceIndex(index, requiredProvenance(docs), docs, mandate); err == nil {
		t.Fatal("orphaned enforced artifact element accepted")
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
	if err := checkProvenanceIndex(index, requiredProvenance(docs), docs, mandate); err == nil {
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
	if _, err := buildProvenance(mandate, constraints, []string{""}); err == nil {
		t.Fatal("predicate with no mandate source accepted")
	}
}

func TestProvenanceAttributesCapListAndEveryApproval(t *testing.T) {
	m := v1MandateStruct(t, map[string]any{
		"allow": map[string]any{
			"permissions": []any{map[string]any{"effect": "spend", "action": "buy", "system": "shop"}},
			"caps":        []any{map[string]any{"key": "k1", "amount": 100, "unit": "USD"}},
		},
		"require_approval": []any{
			map[string]any{"system": "shop", "amount_above": map[string]any{"value": "5.00"}, "approver_role": "a"},
			map[string]any{"system": "shop", "amount_above": map[string]any{"value": "9.00"}, "approver_role": "b"},
		},
	})
	tools := []ToolMapping{{Name: "buy", Action: "buy", System: "shop", BudgetKey: "k1", AllowedArgs: []string{"amount"}, Stage: StageSideEffect}}
	_, constraints, sources, err := mandateConstraints(m, tools)
	if err != nil {
		t.Fatal(err)
	}
	index, err := buildProvenance(m, constraints, sources)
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
}
