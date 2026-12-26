package agentid

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// P17-R02/R07: misspelled config keys are refused at load and listed by
// doctor (AC-E001); multiple failures list together.
func TestP17UnknownKeysRefusedAndListed(t *testing.T) {
	configPath := doctorMintedConfig(t)
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["strict_unmaped"] = true // typo of strict_unmapped
	doc["tools"].([]any)[0].(map[string]any)["credential_ev"] = "X"
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMCPWrapper(configPath); err == nil || !strings.Contains(err.Error(), "AC-E001") {
		t.Fatalf("loader accepted misspelled keys: %v", err)
	}
	t.Setenv("TRYIT_DOWNSTREAM_TOKEN", "x")
	out, _, code := runCLI(t, "doctor", "--config", configPath)
	if code != 1 {
		t.Fatalf("doctor exit=%d want 1: %s", code, out)
	}
	if !strings.Contains(out, "AC-E001") || !strings.Contains(out, "strict_unmaped") || !strings.Contains(out, "credential_ev") {
		t.Fatalf("doctor did not list unknown keys:\n%s", out)
	}
}

// P17-R07: doctor lists every failure at once (bad keys + missing cred).
func TestP17DoctorListsAllFailures(t *testing.T) {
	const varName = "P17_DOCTOR_UNSET_TOKEN"
	_ = os.Unsetenv(varName)
	configPath := doctorMintedConfig(t)
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["bogus_key"] = true
	doc["tools"].([]any)[0].(map[string]any)["credential_env"] = varName
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0600); err != nil {
		t.Fatal(err)
	}
	out, _, code := runCLI(t, "doctor", "--config", configPath)
	if code != 1 {
		t.Fatalf("doctor exit=%d want 1: %s", code, out)
	}
	if !strings.Contains(out, "AC-E001") || !strings.Contains(out, "AC-E003") {
		t.Fatalf("doctor did not list all failures:\n%s", out)
	}
}

// P17-R01/R05: quickstart activation record names the first denied
// receipt (chronologically first call) with method/environment context.
func TestP17QuickstartActivationRecord(t *testing.T) {
	dir := t.TempDir()
	stdout, _, code := runCLI(t, "quickstart", "--out", dir)
	if code != 0 {
		t.Fatalf("quickstart exit=%d out=%s", code, stdout)
	}
	bundle, err := LoadEvidenceBundle(filepath.Join(dir, "quickstart-bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	var deniedID string
	for _, raw := range bundle.Receipts {
		r := ReceiptFromMap(AsMap(raw))
		if stringField(r.Decision, "result") == "denied" {
			deniedID = r.ID
			break
		}
	}
	if deniedID == "" {
		t.Fatal("quickstart bundle has no denied receipt")
	}
	if !strings.Contains(stdout, "first denied receipt: "+deniedID) {
		t.Fatalf("quickstart output lacks denied receipt id:\n%s", stdout)
	}
	if !strings.Contains(stdout, "activation:") || !strings.Contains(stdout, "time_to_first_denied=") {
		t.Fatalf("activation record line missing:\n%s", stdout)
	}
}

// P17-R03: import writes drafts only; the source harness config is
// byte-identical afterwards (never modified before a confirmed diff).
func TestP17ImportLeavesSourceUnchanged(t *testing.T) {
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
	settingsData, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(settingsPath, settingsData, 0600); err != nil {
		t.Fatal(err)
	}
	before := sha256.Sum256(settingsData)
	outDir := filepath.Join(dir, "imported")
	if _, _, code := runCLI(t, "doctor", "--import", settingsPath, "--out", outDir); code != 0 {
		t.Fatalf("import exit=%d", code)
	}
	after, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(after) != before {
		t.Fatal("import modified the source harness config (dry-run violated)")
	}
	if _, err := os.Stat(filepath.Join(outDir, "mandate.draft.json")); err != nil {
		t.Fatalf("import draft missing: %v", err)
	}
}

// P17-R07: AC-E002 reachable from the raw document when load fails, and
// child-forward tools do not trip AC-E003.
func TestP17DoctorAC002AndChildForwardScoping(t *testing.T) {
	configPath := doctorMintedConfig(t)
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["delegations"] = ""
	doc["bogus_key"] = true
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0600); err != nil {
		t.Fatal(err)
	}
	out, _, code := runCLI(t, "doctor", "--config", configPath)
	if code != 1 {
		t.Fatalf("doctor exit=%d want 1: %s", code, out)
	}
	if !strings.Contains(out, "AC-E002") {
		t.Fatalf("doctor did not list AC-E002 from raw doc:\n%s", out)
	}
	// Child-forward tool (no downstream_url) with unset credential env:
	// doctor must NOT hard-fail AC-E003 for it.
	t.Setenv("TRYIT_DOWNSTREAM_TOKEN", "x")
	configPath2 := doctorMintedConfig(t)
	data2, err := os.ReadFile(configPath2)
	if err != nil {
		t.Fatal(err)
	}
	var doc2 map[string]any
	if err := json.Unmarshal(data2, &doc2); err != nil {
		t.Fatal(err)
	}
	tools := doc2["tools"].([]any)
	for _, raw := range tools {
		tool := raw.(map[string]any)
		if tool["name"] == "echo_via_child" {
			tool["credential_env"] = "P17_CHILD_FORWARD_UNSET"
			delete(tool, "downstream_url")
		}
	}
	patched2, _ := json.Marshal(doc2)
	if err := os.WriteFile(configPath2, patched2, 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Unsetenv("P17_CHILD_FORWARD_UNSET")
	out2, _, code2 := runCLI(t, "doctor", "--config", configPath2)
	if code2 != 0 || strings.Contains(out2, "AC-E003") {
		t.Fatalf("child-forward credential false-failed: exit=%d out=%s", code2, out2)
	}
}
