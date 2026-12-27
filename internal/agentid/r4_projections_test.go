package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// R4 slice (a): projections generate from import-matrix drafts —
// systems unique-sorted from each harness draft's tools, entry from
// the descriptor registry, ceiling side_effect (the draft default).
func TestGenerateProjectionsFromImportDir(t *testing.T) {
	dir := t.TempDir()
	harnessDir := filepath.Join(dir, "claude-mcp")
	if err := os.MkdirAll(harnessDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tools := `[{"name":"fs","action":"fs.call","system":"fs","stage":"side_effect","provenance":"untrusted"},
{"name":"git","action":"git.call","system":"git","stage":"side_effect","provenance":"untrusted"},
{"name":"fs2","action":"fs2.call","system":"fs","stage":"side_effect","provenance":"untrusted"}]`
	if err := os.WriteFile(filepath.Join(harnessDir, "tools.json"), []byte(tools), 0o644); err != nil {
		t.Fatal(err)
	}
	// Unknown harness dir still projects with the wrap default entry.
	otherDir := filepath.Join(dir, "my-editor")
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherDir, "tools.json"),
		[]byte(`[{"name":"x","action":"x.call","system":"x","stage":"side_effect","provenance":"untrusted"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	projections, err := GenerateProjectionsFromImportDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	claude, ok := projections["claude-mcp"]
	if !ok {
		t.Fatalf("missing claude-mcp projection: %+v", projections)
	}
	if len(claude.Systems) != 2 || claude.Systems[0] != "fs" || claude.Systems[1] != "git" {
		t.Fatalf("claude systems = %v, want [fs git] unique-sorted", claude.Systems)
	}
	if claude.Entry != "wrap" {
		t.Fatalf("claude entry = %q, want wrap (descriptor projection)", claude.Entry)
	}
	if claude.CeilingStage != "side_effect" {
		t.Fatalf("ceiling = %q, want side_effect", claude.CeilingStage)
	}
	if projections["my-editor"].Entry != "wrap" {
		t.Fatalf("unknown harness entry = %q, want wrap default", projections["my-editor"].Entry)
	}
}

// R4 slice (a) end-to-end: pack built from import drafts validates
// (projections narrow, never widen) through the existing build path.
func TestPackBuildFromImportDir(t *testing.T) {
	dir := t.TempDir()
	mdata, err := json.Marshal(v1Mandate(map[string]any{
		"allow": map[string]any{"permissions": []any{
			map[string]any{"effect": "read", "action": "fs.read", "system": "fs"},
			map[string]any{"effect": "write", "action": "git.push", "system": "git"},
		}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	mandatePath := filepath.Join(dir, "mandate.json")
	if err := os.WriteFile(mandatePath, mdata, 0o600); err != nil {
		t.Fatal(err)
	}
	tools := []ToolMapping{
		{Name: "fs_read", Action: "fs.read", System: "fs", Effect: "read", Stage: StageRead, Provenance: ProvenanceTrusted},
		{Name: "git_push", Action: "git.push", System: "git", Effect: "write", Stage: StageSideEffect, Provenance: ProvenanceTrusted},
	}
	tdata, err := json.Marshal(tools)
	if err != nil {
		t.Fatal(err)
	}
	toolsPath := filepath.Join(dir, "tools.json")
	if err := os.WriteFile(toolsPath, tdata, 0o600); err != nil {
		t.Fatal(err)
	}
	importDir := filepath.Join(dir, "import")
	draftDir := filepath.Join(importDir, "claude-mcp")
	if err := os.MkdirAll(draftDir, 0o755); err != nil {
		t.Fatal(err)
	}
	draft := `[{"name":"fs","action":"fs.call","system":"fs","stage":"side_effect","provenance":"untrusted"}]`
	if err := os.WriteFile(filepath.Join(draftDir, "tools.json"), []byte(draft), 0o644); err != nil {
		t.Fatal(err)
	}
	pack, err := BuildMandatePackFromImportDir(mandatePath, toolsPath, "", importDir)
	if err != nil {
		t.Fatalf("pack from import dir: %v", err)
	}
	proj, ok := pack.Projections["claude-mcp"]
	if !ok || len(proj.Systems) != 1 || proj.Systems[0] != "fs" {
		t.Fatalf("projection = %+v", pack.Projections)
	}
	if err := pack.Validate(); err != nil {
		t.Fatalf("generated pack must validate: %v", err)
	}
}
