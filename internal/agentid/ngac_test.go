package agentid

import (
	"testing"
)

func ngacGraph() map[string]any {
	return map[string]any{
		"nodes": map[string]any{
			"u1":       "user",
			"Group1":   "user_attribute",
			"Project1": "object_attribute",
			"o1":       "object",
			"pc1":      "policy_class",
		},
		"assignments": []any{
			map[string]any{"from": "u1", "to": "Group1"},
			map[string]any{"from": "Group1", "to": "pc1"},
			map[string]any{"from": "o1", "to": "Project1"},
			map[string]any{"from": "Project1", "to": "pc1"},
		},
		"associations": []any{
			map[string]any{"user_attribute": "Group1", "rights": []any{"read", "write"}, "target_attribute": "Project1"},
		},
		"prohibitions": []any{},
	}
}

func TestVerifyNGACPolicyGraph(t *testing.T) {
	graph, err := VerifyNGACPolicyGraph(ngacGraph())
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Nodes) != 5 || len(graph.Assignments) != 4 || len(graph.Associations) != 1 {
		t.Fatalf("graph = %+v", graph)
	}
}

func TestEvaluateNGACRequestAllowsAssociation(t *testing.T) {
	graph, err := VerifyNGACPolicyGraph(ngacGraph())
	if err != nil {
		t.Fatal(err)
	}
	decision, err := EvaluateNGACRequest(graph, NGACRequest{User: "u1", Right: "read", Object: "o1"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Outcome != "valid" {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestEvaluateNGACRequestUsesTransitiveContainment(t *testing.T) {
	raw := ngacGraph()
	nodes := AsMap(raw["nodes"])
	nodes["Team"] = "user_attribute"
	nodes["Folder"] = "object_attribute"
	raw["assignments"] = []any{
		map[string]any{"from": "u1", "to": "Team"},
		map[string]any{"from": "Team", "to": "Group1"},
		map[string]any{"from": "Group1", "to": "pc1"},
		map[string]any{"from": "o1", "to": "Folder"},
		map[string]any{"from": "Folder", "to": "Project1"},
		map[string]any{"from": "Project1", "to": "pc1"},
	}
	graph, err := VerifyNGACPolicyGraph(raw)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := EvaluateNGACRequest(graph, NGACRequest{User: "u1", Right: "write", Object: "o1"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Outcome != "valid" {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestEvaluateNGACRequestProhibitionDominates(t *testing.T) {
	raw := ngacGraph()
	raw["prohibitions"] = []any{
		map[string]any{"user": "u1", "rights": []any{"write"}, "target_attribute": "Project1"},
	}
	graph, err := VerifyNGACPolicyGraph(raw)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := EvaluateNGACRequest(graph, NGACRequest{User: "u1", Right: "write", Object: "o1"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Outcome != "invalid" || decision.Reason != "prohibition denies write" {
		t.Fatalf("decision = %+v", decision)
	}
	decision, err = EvaluateNGACRequest(graph, NGACRequest{User: "u1", Right: "read", Object: "o1"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Outcome != "valid" {
		t.Fatalf("read decision = %+v", decision)
	}
}

func TestEvaluateNGACRequestImplicitDeny(t *testing.T) {
	graph, err := VerifyNGACPolicyGraph(ngacGraph())
	if err != nil {
		t.Fatal(err)
	}
	decision, err := EvaluateNGACRequest(graph, NGACRequest{User: "u1", Right: "execute", Object: "o1"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Outcome != "invalid" || decision.Reason != "implicit deny: no NGAC privilege" {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestVerifyNGACPolicyGraphRejectsInvalid(t *testing.T) {
	tests := []struct {
		name     string
		mutate   func(map[string]any)
		expected string
	}{
		{"missing nodes", func(r map[string]any) { delete(r, "nodes") }, "nodes required"},
		{"unknown node type", func(r map[string]any) { AsMap(r["nodes"])["u1"] = "robot" }, "invalid node type"},
		{"no policy class", func(r map[string]any) { delete(AsMap(r["nodes"]), "pc1") }, "exactly one policy class required"},
		{"two policy classes", func(r map[string]any) { AsMap(r["nodes"])["pc2"] = "policy_class" }, "exactly one policy class required"},
		{"dangling assignment", func(r map[string]any) {
			r["assignments"] = []any{map[string]any{"from": "u1", "to": "missing"}}
		}, "unknown node in assignment"},
		{"assignment cycle", func(r map[string]any) {
			AsMap(r["nodes"])["A"] = "user_attribute"
			r["assignments"] = []any{
				map[string]any{"from": "A", "to": "Group1"},
				map[string]any{"from": "Group1", "to": "A"},
			}
		}, "assignment cycle"},
		{"user to object attribute", func(r map[string]any) {
			r["assignments"] = []any{map[string]any{"from": "u1", "to": "Project1"}}
		}, "invalid assignment types"},
		{"object to user attribute", func(r map[string]any) {
			r["assignments"] = []any{map[string]any{"from": "o1", "to": "Group1"}}
		}, "invalid assignment types"},
		{"attribute to user", func(r map[string]any) {
			r["assignments"] = []any{map[string]any{"from": "Group1", "to": "u1"}}
		}, "invalid assignment types"},
		{"no path to policy class", func(r map[string]any) {
			r["assignments"] = []any{
				map[string]any{"from": "u1", "to": "Group1"},
				map[string]any{"from": "o1", "to": "Project1"},
			}
		}, "no path to policy class"},
		{"invalid association", func(r map[string]any) {
			r["associations"] = []any{map[string]any{"user_attribute": "missing", "rights": []any{"read"}, "target_attribute": "Project1"}}
		}, "unknown node in association"},
		{"empty rights", func(r map[string]any) {
			r["associations"] = []any{map[string]any{"user_attribute": "Group1", "rights": []any{}, "target_attribute": "Project1"}}
		}, "rights must be non-empty"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := ngacGraph()
			tc.mutate(raw)
			_, err := VerifyNGACPolicyGraph(raw)
			oauthExpectError(t, err, tc.expected)
		})
	}
}

func TestEvaluateNGACRequestRejectsUnknownActor(t *testing.T) {
	graph, err := VerifyNGACPolicyGraph(ngacGraph())
	if err != nil {
		t.Fatal(err)
	}
	_, err = EvaluateNGACRequest(graph, NGACRequest{User: "missing", Right: "read", Object: "o1"})
	oauthExpectError(t, err, "unknown user")
}
