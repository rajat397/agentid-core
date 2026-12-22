package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorImportClaudeSettings(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := filepath.Join(dir, "mcp.json")
	settings := map[string]any{
		"hooks": map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"matcher": "mcp__ads__purchase_ad_credit",
					"hooks": []any{
						map[string]any{"type": "command", "command": "agentid",
							"args": []any{"claude-hook", "--config", configPath}},
					},
				},
			},
		},
	}
	settingsData, _ := json.Marshal(settings)
	settingsPath := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(settingsPath, settingsData, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "imported")
	out, errOut, code := runCLI(t, "doctor", "--import", settingsPath, "--out", outDir)
	if code != 0 {
		t.Fatalf("doctor --import exit %d stdout=%s stderr=%s", code, out, errOut)
	}
	draftPath := filepath.Join(outDir, "mandate.draft.json")
	assertGeneratedDraft(t, draftPath)
	data, err := os.ReadFile(draftPath)
	if err != nil {
		t.Fatalf("draft mandate missing: %v", err)
	}
	var draft Mandate
	if err := json.Unmarshal(data, &draft); err != nil {
		t.Fatal(err)
	}
	if draft.AgentID == "" {
		t.Fatalf("draft agent_id empty: %s", data)
	}
	if len(draft.Allow.Systems) == 0 {
		t.Fatalf("draft systems empty: %s", data)
	}
	if !strings.Contains(out, "imported") {
		t.Fatalf("doctor import summary missing:\n%s", out)
	}
	// The draft must compile: reuse the imported tools file.
	toolsPath := filepath.Join(outDir, "tools.json")
	if _, err := os.Stat(toolsPath); err != nil {
		t.Fatalf("imported tools.json missing: %v", err)
	}
	compileAndLoad(t, legacyDraftAsV1(t, draftPath, toolsPath), toolsPath, filepath.Join(dir, "compiled"))
}

func TestDoctorImportRejectsWithoutAgentidHook(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"hooks":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "doctor", "--import", settingsPath, "--out", filepath.Join(dir, "out")); code == 0 {
		t.Fatal("doctor --import accepted settings without an agentid hook")
	}
}
