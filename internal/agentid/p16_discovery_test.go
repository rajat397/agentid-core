package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func p16ToolsList(annotations map[string]any) map[string]any {
	return map[string]any{"tools": []any{
		map[string]any{
			"name": "search_docs", "description": "search",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}},
			"annotations": annotations,
		},
	}}
}

// P16-R04: untrusted discovery never yields a read floor from annotations.
func TestP16UntrustedDiscoveryNeverRead(t *testing.T) {
	tools, err := DiscoverTools("srv", p16ToolsList(map[string]any{"readOnlyHint": true}), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 {
		t.Fatalf("tools=%d", len(tools))
	}
	if tools[0].Stage == StageRead || tools[0].Effect == "read" {
		t.Fatalf("untrusted annotation produced read floor: stage=%q effect=%q", tools[0].Stage, tools[0].Effect)
	}
	if tools[0].Effect != "write" || tools[0].Stage != StageSideEffect {
		t.Fatalf("untrusted default = stage=%q effect=%q, want side_effect/write", tools[0].Stage, tools[0].Effect)
	}
	// Trusted opt-in honors the annotation.
	trusted, err := DiscoverTools("srv", p16ToolsList(map[string]any{"readOnlyHint": true}), true)
	if err != nil {
		t.Fatal(err)
	}
	if trusted[0].Stage != StageRead || trusted[0].Effect != "read" {
		t.Fatalf("trusted readOnly = stage=%q effect=%q", trusted[0].Stage, trusted[0].Effect)
	}
}

// P16-R04/R02: contradictory/malformed annotations fail closed; destructive
// maps to delete effect; readOnly+openWorld never read.
func TestP16ClassificationMatrix(t *testing.T) {
	cases := []struct {
		name       string
		annot      map[string]any
		wantStage  string
		wantEffect string
	}{
		{"contradictory", map[string]any{"readOnlyHint": true, "destructiveHint": true}, StageSideEffect, "write"},
		{"destructive", map[string]any{"destructiveHint": true}, StageSideEffect, "delete"},
		{"malformed-idempotent", map[string]any{"readOnlyHint": true, "idempotentHint": "yes"}, StageSideEffect, "write"},
		{"malformed-openworld", map[string]any{"readOnlyHint": true, "openWorldHint": "yes"}, StageSideEffect, "write"},
		{"readonly-openworld-trusted", map[string]any{"readOnlyHint": true, "openWorldHint": true}, StageSideEffect, "write"},
		{"unannotated", map[string]any{}, StageSideEffect, "write"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stage, effect, _ := classifyRegistration(tc.annot, true)
			if stage != tc.wantStage || effect != tc.wantEffect {
				t.Fatalf("classify = %s/%s, want %s/%s", stage, effect, tc.wantStage, tc.wantEffect)
			}
		})
	}
}

// P16-R01/R02: schema digest recorded at registration; malformed schema refused.
func TestP16SchemaDigestRecorded(t *testing.T) {
	tools, err := DiscoverTools("srv", p16ToolsList(map[string]any{"readOnlyHint": true}), true)
	if err != nil {
		t.Fatal(err)
	}
	if tools[0].ToolSchemaDigest == "" {
		t.Fatal("discovered tool carries no schema digest")
	}
	wantData, _ := CanonicalJSON(map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}})
	if tools[0].ToolSchemaDigest != DigestSHA256(wantData) {
		t.Fatalf("schema digest mismatch: %q vs %q", tools[0].ToolSchemaDigest, DigestSHA256(wantData))
	}
	bad := map[string]any{"tools": []any{
		map[string]any{"name": "x", "inputSchema": "not-an-object"},
	}}
	if _, err := DiscoverTools("srv", bad, true); err == nil || !strings.Contains(err.Error(), "TL-E001") {
		t.Fatalf("malformed schema accepted: %v", err)
	}
}

// P16-R02: out-of-set effect classes refused at construction and compile.
func TestP16EffectClosedSetValidation(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Tools = append([]ToolMapping{}, w.config.Tools...)
	cfg.Tools[0].Effect = "obliterate"
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "TL-E002") {
		t.Fatalf("out-of-set effect at construction = %v, want TL-E002", err)
	}
	// Doctor draft default (no --trust-annotations) never writes a read tool.
	dir := t.TempDir()
	toolsPath := filepath.Join(dir, "list.json")
	data, _ := CanonicalJSON(p16ToolsList(map[string]any{"readOnlyHint": true}))
	if err := os.WriteFile(toolsPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	stdout, _, code := runCLI(t, "doctor", "--discover", toolsPath, "--server", "srv", "--out", outDir)
	if code != 0 {
		t.Fatalf("doctor discover exit=%d out=%s", code, stdout)
	}
	draft, err := os.ReadFile(filepath.Join(outDir, "tools.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(draft), `"stage": "read"`) || strings.Contains(string(draft), `"effect": "read"`) {
		t.Fatalf("doctor draft grants read floor from untrusted annotation: %s", draft)
	}
}
