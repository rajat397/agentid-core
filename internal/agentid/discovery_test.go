package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func toolsListFixture() map[string]any {
	return map[string]any{
		"tools": []any{
			map[string]any{
				"name": "search_docs", "description": "read docs",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
					"query": map[string]any{"type": "string"}, "limit": map[string]any{"type": "integer"},
				}},
				"annotations": map[string]any{"readOnlyHint": true},
			},
			map[string]any{
				"name": "delete_user",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
					"user_id": map[string]any{"type": "string"},
				}},
				"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": true},
			},
			map[string]any{
				"name":        "update_settings",
				"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true},
			},
			map[string]any{"name": "unannotated_tool"},
		},
	}
}

func TestClassifyToolEffect(t *testing.T) {
	cases := []struct {
		name        string
		annotations map[string]any
		want        string
	}{
		{"read-only", map[string]any{"readOnlyHint": true}, StageRead},
		{"explicit destructive", map[string]any{"readOnlyHint": false, "destructiveHint": true}, StageSideEffect},
		{"mutating non-destructive", map[string]any{"readOnlyHint": false, "destructiveHint": false}, StageWrite},
		{"idempotent write stays write", map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true}, StageWrite},
		{"unannotated", nil, StageSideEffect},
		{"contradictory destructive wins", map[string]any{"readOnlyHint": true, "destructiveHint": true}, StageSideEffect},
		{"wrong type fails closed", map[string]any{"readOnlyHint": "yes"}, StageSideEffect},
		{"open-world alone is not a stage", map[string]any{"openWorldHint": true}, StageSideEffect},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stage, reason := ClassifyToolEffect(tc.annotations)
			if stage != tc.want {
				t.Fatalf("stage = %q want %q (%s)", stage, tc.want, reason)
			}
			if reason == "" {
				t.Fatal("classification must state a reason")
			}
		})
	}
}

func TestDiscoverTools(t *testing.T) {
	tools, err := DiscoverTools("filesystem", toolsListFixture(), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 4 {
		t.Fatalf("tools = %d", len(tools))
	}
	byName := map[string]ToolMapping{}
	for _, tool := range tools {
		byName[tool.Name] = tool
	}
	search := byName["search_docs"]
	if search.System != "filesystem" || search.Action != "filesystem.search_docs" || search.Stage != StageRead {
		t.Fatalf("search_docs mapping = %+v", search)
	}
	if strings.Join(search.AllowedArgs, ",") != "limit,query" {
		t.Fatalf("allowed args = %v (sorted schema properties)", search.AllowedArgs)
	}
	if byName["delete_user"].Stage != StageSideEffect {
		t.Fatalf("delete_user stage = %q", byName["delete_user"].Stage)
	}
	if byName["update_settings"].Stage != StageWrite {
		t.Fatalf("update_settings stage = %q", byName["update_settings"].Stage)
	}
	if byName["unannotated_tool"].Stage != StageSideEffect {
		t.Fatalf("unannotated stage = %q (must fail closed)", byName["unannotated_tool"].Stage)
	}
	if byName["unannotated_tool"].AllowedArgs != nil {
		t.Fatalf("no-schema tool allowed args = %v, want nil", byName["unannotated_tool"].AllowedArgs)
	}
}

func TestDiscoverToolsErrors(t *testing.T) {
	if _, err := DiscoverTools("", toolsListFixture(), true); err == nil {
		t.Fatal("empty server name accepted")
	}
	if _, err := DiscoverTools("bad server", toolsListFixture(), true); err == nil {
		t.Fatal("unsafe server name accepted")
	}
	if _, err := DiscoverTools("s", map[string]any{}, true); err == nil {
		t.Fatal("missing tools key accepted")
	}
	if _, err := DiscoverTools("s", map[string]any{"tools": []any{}}, true); err == nil {
		t.Fatal("empty tools list accepted")
	}
	if _, err := DiscoverTools("s", map[string]any{"tools": []any{
		map[string]any{"name": "dup"}, map[string]any{"name": "dup"},
	}}, true); err == nil {
		t.Fatal("duplicate tool names accepted")
	}
	if _, err := DiscoverTools("s", map[string]any{"tools": []any{
		map[string]any{"name": "bad name!"},
	}}, true); err == nil {
		t.Fatal("unsafe tool name accepted")
	}
	if _, err := DiscoverTools("s", map[string]any{"tools": []any{
		map[string]any{"name": "ok", "inputSchema": map[string]any{"properties": map[string]any{"bad arg!": map[string]any{}}}},
	}}, true); err == nil {
		t.Fatal("unsafe argument name accepted")
	}
}

func TestDoctorDiscoverCLI(t *testing.T) {
	dir := t.TempDir()
	toolsPath := filepath.Join(dir, "tools-list.json")
	data, _ := json.Marshal(toolsListFixture())
	if err := os.WriteFile(toolsPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "discovered")
	stdout, errOut, code := runCLI(t, "doctor", "--trust-annotations", "--discover", toolsPath, "--server", "filesystem", "--out", outDir)
	if code != 0 {
		t.Fatalf("discover exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "search_docs: read") {
		t.Fatalf("classification summary missing:\n%s", stdout)
	}
	if !strings.Contains(stdout+errOut, "server-declared") {
		t.Fatalf("must warn that annotations are server-declared:\n%s\n%s", stdout, errOut)
	}
	toolsData, err := os.ReadFile(filepath.Join(outDir, "tools.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tools []ToolMapping
	if err := json.Unmarshal(toolsData, &tools); err != nil {
		t.Fatal(err)
	}
	if len(tools) != 4 {
		t.Fatalf("written tools = %d", len(tools))
	}
	assertGeneratedDraft(t, filepath.Join(outDir, "mandate.draft.json"))
	compileAndLoad(t, legacyDraftAsV1(t, filepath.Join(outDir, "mandate.draft.json"), filepath.Join(outDir, "tools.json")), filepath.Join(outDir, "tools.json"), filepath.Join(dir, "compiled"))
}
