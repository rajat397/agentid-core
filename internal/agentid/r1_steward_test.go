package agentid

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// R1 slice (a): the steward report turns observed registry drift, new
// tools, and mandate expiry into one owner-facing report — the weekly
// change drill's first step (no hand-assembled JSON archaeology).
func TestStewardReportWeeklyChange(t *testing.T) {
	dir := t.TempDir()
	regs := `[
  {"harness_id":"h","server":"s","tool_name":"T","schema_digest":"sha256:aaa","manifest_digest":"m1","effect_class":"read","stage":"read","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-20T00:00:00Z"},
  {"harness_id":"h","server":"s","tool_name":"T","schema_digest":"sha256:bbb","manifest_digest":"m2","effect_class":"read","stage":"read","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"},
  {"harness_id":"h","server":"s","tool_name":"U","schema_digest":"sha256:ccc","manifest_digest":"m3","effect_class":"write","stage":"side_effect","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"}
]`
	if err := os.WriteFile(filepath.Join(dir, "registrations.json"), []byte(regs), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewRegistrationStore(dir)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	mandate := &Mandate{ExpiresAt: "2026-12-01T00:00:00Z", RecertifyEvery: "720h", Version: 3}
	report := BuildStewardReport(store, []ToolMapping{{Name: "T"}}, mandate, now)
	if len(report.Drifted) != 1 || report.Drifted[0].ToolName != "T" {
		t.Fatalf("drifted = %+v, want one entry for T", report.Drifted)
	}
	if report.Drifted[0].ActiveSchemaDigest != "sha256:aaa" || report.Drifted[0].DriftedSchemaDigest != "sha256:bbb" {
		t.Fatalf("drift digests wrong: %+v", report.Drifted[0])
	}
	if len(report.NewTools) != 1 || report.NewTools[0].ToolName != "U" {
		t.Fatalf("new tools = %+v, want U only", report.NewTools)
	}
	if !report.MandateExpired {
		t.Fatal("past ExpiresAt must report MandateExpired=true")
	}
	if report.RecertifyEvery != "720h" || report.MandateVersion != 3 {
		t.Fatalf("mandate fields not carried: %+v", report)
	}
	if !strings.Contains(report.GeneratedAt, "2026-12-27") {
		t.Fatalf("GeneratedAt = %q, want injected now", report.GeneratedAt)
	}
}

// R1 slice (b): draft generation chains Version/PrevVersionHash and
// stages new tools side_effect/untrusted — machine-written, unsigned.
func TestStewardDraftGeneration(t *testing.T) {
	dir := t.TempDir()
	regs := `[
  {"harness_id":"h","server":"s","tool_name":"U","schema_digest":"sha256:ccc","manifest_digest":"m3","effect_class":"write","stage":"side_effect","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"}
]`
	if err := os.WriteFile(filepath.Join(dir, "registrations.json"), []byte(regs), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewRegistrationStore(dir)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	mandate := &Mandate{ExpiresAt: "2027-01-01T00:00:00Z", Version: 3}
	_, mandateDraft, toolsDraft, err := GenerateStewardDraft(store, []ToolMapping{{Name: "T"}}, mandate, now)
	if err != nil {
		t.Fatal(err)
	}
	if mandateDraft.Version != 4 {
		t.Fatalf("draft version = %d, want 4", mandateDraft.Version)
	}
	if len(mandateDraft.PrevVersionHash) != 64 {
		t.Fatalf("draft PrevVersionHash must be bare hex digest (canonicalMandateDigest convention), got %q", mandateDraft.PrevVersionHash)
	}
	if strings.HasPrefix(mandateDraft.PrevVersionHash, "sha256:") {
		t.Fatalf("draft PrevVersionHash = %q", mandateDraft.PrevVersionHash)
	}
	found := false
	for _, tool := range toolsDraft {
		if tool.Name == "U" {
			found = true
			if tool.Stage != "side_effect" || tool.Provenance != "untrusted" {
				t.Fatalf("new tool draft = %+v, want side_effect/untrusted", tool)
			}
			if tool.Effect != "write" {
				t.Fatalf("new tool effect = %q, want write (registered class)", tool.Effect)
			}
		}
	}
	if !found {
		t.Fatalf("tools draft missing U: %+v", toolsDraft)
	}
	if mandate.Version != 3 {
		t.Fatal("input mandate mutated")
	}
}

// R1 slice (b) falsifier, second half: the machine-written draft pair
// compiles through the unmodified existing path (signing remains the
// owner's existing step; compile here proves draft shape validity).
func TestStewardDraftCompiles(t *testing.T) {
	dir := t.TempDir()
	regs := `[
  {"harness_id":"h","server":"s","tool_name":"U","schema_digest":"sha256:ccc","manifest_digest":"m3","effect_class":"write","stage":"side_effect","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"}
]`
	if err := os.WriteFile(filepath.Join(dir, "registrations.json"), []byte(regs), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewRegistrationStore(dir)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	base := v1MandateStruct(t, nil)
	_, mandateDraft, toolsDraft, err := GenerateStewardDraft(store, nil, base, now)
	if err != nil {
		t.Fatal(err)
	}
	md, err := json.Marshal(mandateDraft)
	if err != nil {
		t.Fatal(err)
	}
	td, err := json.Marshal(toolsDraft)
	if err != nil {
		t.Fatal(err)
	}
	mandatePath := filepath.Join(dir, "mandate.draft.json")
	toolsPath := filepath.Join(dir, "tools.draft.json")
	if err := os.WriteFile(mandatePath, md, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolsPath, td, 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	if _, _, err := CompileMandate(mandatePath, toolsPath, outDir); err != nil {
		t.Fatalf("steward draft must compile: %v", err)
	}
	// Compile→decide half of the R1b falsifier: the compiled draft bundle
	// loads as a gate and decides a call to the newly granted tool U
	// (receipt minted; approval-required is a decision, load failure
	// is not). Signed-mandate compile is covered by the P1 widening
	// suite; here the draft compiles through the default path.
	wrapper, err := LoadMCPWrapper(filepath.Join(outDir, "mcp.json"))
	if err != nil {
		t.Fatalf("compiled draft must load as a gate: %v", err)
	}
	request, _ := DecodeJSON(MCPRequestJSON(1, "U", map[string]any{"ref": "r1"}))
	resp := wrapper.HandleRPC(context.Background(), AsMap(request))
	if AsMap(resp["result"]) == nil && AsMap(resp["error"]) == nil {
		t.Fatalf("gate must decide the drafted tool call: %+v", resp)
	}
	if len(wrapper.ledger.Receipts) == 0 {
		t.Fatal("decided call must mint a receipt")
	}
}

// F5: the draft carries a permission grant for each classified new
// tool (effect/action/system triple mirroring the tools draft), so
// sign-off alone — no hand-edit — makes the staged tool decidable.
func TestStewardDraftGrantsNewToolPermission(t *testing.T) {
	dir := t.TempDir()
	regs := `[
  {"harness_id":"h","server":"s","tool_name":"U","schema_digest":"sha256:ccc","manifest_digest":"m3","effect_class":"write","stage":"side_effect","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"}
]`
	if err := os.WriteFile(filepath.Join(dir, "registrations.json"), []byte(regs), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	mandate := &Mandate{ExpiresAt: "2027-01-01T00:00:00Z", Version: 1}
	_, mandateDraft, _, err := GenerateStewardDraft(NewRegistrationStore(dir), nil, mandate, now)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range mandateDraft.Allow.Permissions {
		if g.Effect == "write" && g.Action == "U" && g.System == "s" {
			found = true
		}
	}
	if !found {
		t.Fatalf("draft missing grant for U: %+v", mandateDraft.Allow.Permissions)
	}
	if mandateDraft.Version != 2 || len(mandateDraft.PrevVersionHash) != 64 {
		t.Fatalf("draft chaining wrong: version=%d prev=%q", mandateDraft.Version, mandateDraft.PrevVersionHash)
	}
}

// R1 slice (c): the child draft is a time-boxed attenuated variant of
// the slice-(b) draft — only the new-tool grants, inside a UTC
// window, verified against the draft by the Attenuate lattice.
func TestStewardDraftChildWindow(t *testing.T) {
	dir := t.TempDir()
	regs := `[
  {"harness_id":"h","server":"s","tool_name":"U","schema_digest":"sha256:ccc","manifest_digest":"m3","effect_class":"write","stage":"side_effect","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"}
]`
	if err := os.WriteFile(filepath.Join(dir, "registrations.json"), []byte(regs), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewRegistrationStore(dir)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	parent := &Mandate{ExpiresAt: "2027-01-01T00:00:00Z", Version: 1,
		Allow: MandateAllow{Permissions: []Grant{{Effect: "read", Action: "keep.read", System: "s"}}}}
	_, child, err := GenerateStewardDraftChild(store, nil, parent, now, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(child.Allow.Permissions) != 1 || child.Allow.Permissions[0].Action != "U" {
		t.Fatalf("child permissions = %+v, want only the new-tool grant", child.Allow.Permissions)
	}
	if len(child.Allow.Windows) != 1 {
		t.Fatalf("child windows = %+v, want one", child.Allow.Windows)
	}
	w := child.Allow.Windows[0]
	if w.TZ != "UTC" || w.From != now.Format(time.RFC3339) || w.Until != now.Add(2*time.Hour).Format(time.RFC3339) {
		t.Fatalf("child window = %+v", w)
	}
	if child.Version != 2 {
		t.Fatalf("child version = %d, want 2 (same line as slice-b draft)", child.Version)
	}
}
