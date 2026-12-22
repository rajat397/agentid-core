package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorImportMCPClientConfig(t *testing.T) {
	dir := t.TempDir()
	client := map[string]any{
		"mcpServers": map[string]any{
			"filesystem": map[string]any{"command": "npx", "args": []any{"-y", "@modelcontextprotocol/server-filesystem", "/tmp"}},
			"echo":       map[string]any{"command": "/tmp/tryit/echo_server", "args": []any{}},
		},
	}
	data, _ := json.Marshal(client)
	clientPath := filepath.Join(dir, ".mcp.json")
	if err := os.WriteFile(clientPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "imported")
	stdout, errOut, code := runCLI(t, "doctor", "--import-mcp", clientPath, "--out", outDir)
	if code != 0 {
		t.Fatalf("import exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	assertGeneratedDraft(t, filepath.Join(outDir, "mandate.draft.json"))
	draftData, err := os.ReadFile(filepath.Join(outDir, "mandate.draft.json"))
	if err != nil {
		t.Fatal(err)
	}
	var draft Mandate
	if err := json.Unmarshal(draftData, &draft); err != nil {
		t.Fatal(err)
	}
	if len(draft.Allow.Systems) != 2 {
		t.Fatalf("draft systems=%v", draft.Allow.Systems)
	}
	toolsPath := filepath.Join(outDir, "tools.json")
	toolsData, err := os.ReadFile(toolsPath)
	if err != nil {
		t.Fatal(err)
	}
	var tools []ToolMapping
	if err := json.Unmarshal(toolsData, &tools); err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 {
		t.Fatalf("imported tools=%d", len(tools))
	}
	names := tools[0].Name + "," + tools[1].Name
	if !strings.Contains(names, "filesystem") || !strings.Contains(names, "echo") {
		t.Fatalf("tool names=%q", names)
	}
	if !strings.Contains(stdout+errOut, "tools/list") {
		t.Fatalf("import must warn to verify tool names via tools/list:\n%s\n%s", stdout, errOut)
	}
	// Draft compiles and loads (placeholders are explicit, not enforced-truth).
	compileAndLoad(t, legacyDraftAsV1(t, filepath.Join(outDir, "mandate.draft.json"), toolsPath), toolsPath, filepath.Join(dir, "compiled"))
}

func TestDoctorImportMCPRejectsEmpty(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".mcp.json")
	if err := os.WriteFile(p, []byte(`{"mcpServers":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "doctor", "--import-mcp", p, "--out", filepath.Join(dir, "out")); code == 0 {
		t.Fatal("empty mcpServers accepted")
	}
}

func TestDoctorImportVSCodeServersShape(t *testing.T) {
	dir := t.TempDir()
	client := map[string]any{
		"servers": map[string]any{
			"filesystem": map[string]any{"command": "npx", "args": []any{"-y", "@modelcontextprotocol/server-filesystem", "/tmp"}},
		},
	}
	data, _ := jsonMarshalForTest(t, client)
	clientPath := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(clientPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "imported")
	stdout, errOut, code := runCLI(t, "doctor", "--import-mcp", clientPath, "--out", outDir)
	if code != 0 {
		t.Fatalf("import exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "imported 1 servers") {
		t.Fatalf("summary missing:\n%s", stdout)
	}
}
