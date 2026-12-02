package agentid

import (
	"fmt"
	"testing"
)

func TestToolMappingConvention(t *testing.T) {
	// Duplicate names must fail.
	dup := []ToolMapping{
		{Name: "purchase", Action: "a.b", System: "s", ResourceType: "r", AllowedArgs: []string{"x"}, Stage: "side_effect", Provenance: "trusted", CredentialEnv: "TOKEN"},
		{Name: "purchase", Action: "a.b", System: "s", ResourceType: "r", AllowedArgs: []string{"x"}, Stage: "side_effect", Provenance: "trusted", CredentialEnv: "TOKEN"},
	}
	if err := checkToolMappings(dup); err == nil {
		t.Fatal("duplicate names should fail")
	}
	// 51 tools without namespacing must fail.
	many := make([]ToolMapping, 51)
	for i := range many {
		many[i] = ToolMapping{
			Name: fmt.Sprintf("tool_%02d", i), Action: "a.b", System: "meta-ads",
			ResourceType: "r", AllowedArgs: []string{"x"}, Stage: "side_effect",
			Provenance: "trusted", CredentialEnv: "TOKEN",
		}
	}
	if err := checkToolMappings(many); err == nil {
		t.Fatal("51 tools without system prefix should fail")
	}
	// 51 tools with correct prefix should pass.
	for i := range many {
		many[i].Name = fmt.Sprintf("meta_ads__tool_%02d", i)
	}
	if err := checkToolMappings(many); err != nil {
		t.Fatalf("namespaced 51 should pass: %v", err)
	}
}
