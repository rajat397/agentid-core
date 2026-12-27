package agentid

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// P3-7 CLI falsifiers: steward report exit codes, draft write +
// non-empty refusal, doctor --alerts happy path through a compiled
// config — pinned in-repo so wiring regressions fail the suite.

func stewardFixtureDir(t *testing.T, regs string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "registrations.json"), []byte(regs), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tools.json"), []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mandate.json"),
		[]byte(`{"version":1,"expires_at":"2027-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

const driftRegs = `[
  {"harness_id":"h","server":"s","tool_name":"T","schema_digest":"sha256:aaa","manifest_digest":"m1","effect_class":"read","stage":"read","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-20T00:00:00Z"},
  {"harness_id":"h","server":"s","tool_name":"T","schema_digest":"sha256:bbb","manifest_digest":"m2","effect_class":"read","stage":"read","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"}
]`

func TestStewardReportCLIExitCodes(t *testing.T) {
	driftDir := stewardFixtureDir(t, driftRegs)
	out, errOut, code := runCLI(t, "steward", "report", "--registrations", driftDir,
		"--tools", filepath.Join(driftDir, "tools.json"), "--mandate", filepath.Join(driftDir, "mandate.json"))
	if code != 1 {
		t.Fatalf("drift report exit = %d, want 1 (stderr=%s)", code, errOut)
	}
	if !strings.Contains(out, `"drifted"`) || !strings.Contains(out, "sha256:bbb") {
		t.Fatalf("drift report missing drift entry:\n%s", out)
	}
	quietDir := stewardFixtureDir(t, `[]`)
	_, _, code = runCLI(t, "steward", "report", "--registrations", quietDir,
		"--tools", filepath.Join(quietDir, "tools.json"), "--mandate", filepath.Join(quietDir, "mandate.json"))
	if code != 0 {
		t.Fatalf("quiet report exit = %d, want 0", code)
	}
}

func TestStewardDraftCLIRefusal(t *testing.T) {
	dir := stewardFixtureDir(t, driftRegs)
	outDir := filepath.Join(dir, "drafts")
	args := []string{"steward", "draft", "--registrations", dir,
		"--tools", filepath.Join(dir, "tools.json"), "--mandate", filepath.Join(dir, "mandate.json"),
		"--out", outDir}
	if _, errOut, code := runCLI(t, args...); code != 0 {
		t.Fatalf("first draft exit = %d, want 0 (stderr=%s)", code, errOut)
	}
	for _, name := range []string{"report.json", "mandate.draft.json", "tools.draft.json"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Fatalf("draft file %s missing: %v", name, err)
		}
	}
	if _, _, code := runCLI(t, args...); code == 0 {
		t.Fatal("second draft into non-empty dir must refuse (exit != 0)")
	}
}

func TestDoctorAlertsCLIHappyPath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	mandatePath, toolsPath := compileFixtures(t, server.URL)
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	regDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(regDir, "registrations.json"), []byte(driftRegs), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, errOut, code := runCLI(t, "doctor", "--alerts", "--config", filepath.Join(out, "mcp.json"),
		"--registrations", regDir, "--mandate", mandatePath)
	if code != 1 {
		t.Fatalf("doctor --alerts with drift exit = %d, want 1 (stderr=%s)", code, errOut)
	}
	if !strings.Contains(stdout, "tool_drift") || !strings.Contains(stdout, "evidence_digest") {
		t.Fatalf("alerts output missing drift event/digest:\n%s", stdout)
	}
	// Quiet: no registrations dir signals -> no drift events.
	stdout, _, code = runCLI(t, "doctor", "--alerts", "--config", filepath.Join(out, "mcp.json"))
	if code == 1 && strings.Contains(stdout, "tool_drift") {
		t.Fatalf("quiet alerts must not fire tool_drift:\n%s", stdout)
	}
}

// R9 slice (c) CLI: second run against the same sink dedupes.
func TestDoctorAlertsCLIDedupe(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	mandatePath, toolsPath := compileFixtures(t, server.URL)
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	regDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(regDir, "registrations.json"), []byte(driftRegs), 0o600); err != nil {
		t.Fatal(err)
	}
	sink := t.TempDir()
	args := []string{"doctor", "--alerts", "--config", filepath.Join(out, "mcp.json"),
		"--registrations", regDir, "--sink", sink}
	stdout, _, code := runCLI(t, args...)
	if code != 1 || !strings.Contains(stdout, "tool_drift") {
		t.Fatalf("first run must fire tool_drift exit1, got code=%d out=%s", code, stdout)
	}
	stdout, _, code = runCLI(t, args...)
	if code != 0 || strings.Contains(stdout, "tool_drift") {
		t.Fatalf("second run must dedupe (exit0, no tool_drift), got code=%d out=%s", code, stdout)
	}
}

// R1b remainder: steward draft --sink embeds the simulate summary in
// the report (draft == current mandate here, so all replayed receipts
// match and nothing would-deny).
func TestStewardDraftSimulateSummary(t *testing.T) {
	sinkDir, mandatePath, toolsPath := simulateSink(t)
	regDir := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "drafts")
	stdout, errOut, code := runCLI(t, "steward", "draft", "--registrations", regDir,
		"--tools", toolsPath, "--mandate", mandatePath, "--sink", sinkDir, "--out", outDir)
	if code != 0 {
		t.Fatalf("steward draft --sink exit = %d, want 0 (stderr=%s out=%s)", code, errOut, stdout)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"simulate"`) || !strings.Contains(string(data), `"matched"`) {
		t.Fatalf("report missing simulate summary:\n%s", data)
	}
	if strings.Contains(string(data), `"would_deny": 0`) == false && strings.Contains(string(data), `"would_deny":0`) == false {
		t.Fatalf("same-mandate draft must would-deny 0:\n%s", data)
	}
}

// R1b remainder: recert-due is computed in the steward report when a
// gate config supplies the issuance anchor.
func TestStewardReportRecertDue(t *testing.T) {
	dir := stewardFixtureDir(t, `[]`)
	// mandate.json from the fixture carries no recertify_every; write one.
	mandate := `{"version":1,"expires_at":"2027-06-01T00:00:00Z","recertify_every":"720h"}`
	if err := os.WriteFile(filepath.Join(dir, "mandate.json"), []byte(mandate), 0o600); err != nil {
		t.Fatal(err)
	}
	dueConfig := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(dueConfig, []byte(`{"mandate_issued_at":"2026-11-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, code := runCLI(t, "steward", "report", "--registrations", dir,
		"--mandate", filepath.Join(dir, "mandate.json"), "--config", dueConfig)
	if code != 1 {
		t.Fatalf("recert-due steward report exit = %d, want 1", code)
	}
	if !strings.Contains(out, `"recert_due": true`) || !strings.Contains(out, `"recert_due_at": "2026-12-01T00:00:00Z"`) {
		t.Fatalf("expected recert due 2026-12-01 in report:\n%s", out)
	}
	freshConfig := filepath.Join(dir, "mcp2.json")
	if err := os.WriteFile(freshConfig, []byte(`{"mandate_issued_at":"2026-12-20T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, code = runCLI(t, "steward", "report", "--registrations", dir,
		"--mandate", filepath.Join(dir, "mandate.json"), "--config", freshConfig)
	if code != 0 {
		t.Fatalf("fresh steward report exit = %d, want 0", code)
	}
	if !strings.Contains(out, `"recert_due": false`) {
		t.Fatalf("expected recert_due false for fresh anchor:\n%s", out)
	}
}

// P3-8: malformed approval_escalation config refuses wrapper load.
func TestApprovalEscalationConfigValidation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	mandatePath, toolsPath := compileFixtures(t, server.URL)
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	configPath := filepath.Join(out, "mcp.json")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["approval_escalation"] = map[string]any{
		"sec-lead": map[string]any{"ttl": "bogus", "deputy_role": "ciso"},
	}
	patched, _ := json.Marshal(cfg)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMCPWrapper(configPath); err == nil || !strings.Contains(err.Error(), "approval_escalation") {
		t.Fatalf("bad escalation ttl must refuse load, got %v", err)
	}
}

// P3-3 falsifier: a validation failure leaves the output dir untouched.
func TestStewardDraftFailureLeavesOutDirUntouched(t *testing.T) {
	dir := stewardFixtureDir(t, driftRegs)
	outDir := filepath.Join(dir, "drafts")
	_, _, code := runCLI(t, "steward", "draft", "--registrations", dir,
		"--tools", filepath.Join(dir, "tools.json"), "--mandate", filepath.Join(dir, "mandate.json"),
		"--child-window", "bogus", "--out", outDir)
	if code == 0 {
		t.Fatal("invalid child-window must fail")
	}
	if entries, err := os.ReadDir(outDir); err == nil && len(entries) > 0 {
		t.Fatalf("failed draft must not publish files, found %v", entries)
	}
}

// P3-1 falsifier: a mid-publish write failure removes already
// published files (no partial draft set left behind).
func TestPublishStagedDraftsCleanupOnFailure(t *testing.T) {
	staging := t.TempDir()
	for _, name := range []string{"mandate.draft.json", "tools.draft.json", "report.json"} {
		if err := os.WriteFile(filepath.Join(staging, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outDir := t.TempDir()
	// Block tools.draft.json with a directory so its write fails.
	if err := os.Mkdir(filepath.Join(outDir, "tools.draft.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := publishStagedDrafts(staging, outDir); err == nil {
		t.Fatal("publish onto a directory target must fail")
	}
	if _, err := os.Stat(filepath.Join(outDir, "mandate.draft.json")); !os.IsNotExist(err) {
		t.Fatalf("partial publish must be cleaned up, stat err=%v", err)
	}
}
