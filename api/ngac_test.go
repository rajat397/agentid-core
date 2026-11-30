package api

import "testing"

func TestNGACVerifierPublicWrappers(t *testing.T) {
	raw := map[string]any{
		"nodes": map[string]any{
			"u1":     "user",
			"Group1": "user_attribute",
			"Proj":   "object_attribute",
			"o1":     "object",
			"pc1":    "policy_class",
		},
		"assignments": []any{
			map[string]any{"from": "u1", "to": "Group1"},
			map[string]any{"from": "Group1", "to": "pc1"},
			map[string]any{"from": "o1", "to": "Proj"},
			map[string]any{"from": "Proj", "to": "pc1"},
		},
		"associations": []any{
			map[string]any{"user_attribute": "Group1", "rights": []any{"read"}, "target_attribute": "Proj"},
		},
		"prohibitions": []any{},
	}
	graph, err := VerifyNGACPolicyGraph(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Nodes) != 5 {
		t.Fatalf("nodes = %d", len(graph.Nodes))
	}
	decision, err := EvaluateNGACRequest(graph, NGACRequest{User: "u1", Right: "read", Object: "o1"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Outcome != "valid" {
		t.Fatalf("decision = %+v", decision)
	}
}
