package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func doctorMintedConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	return filepath.Join(dir, "mcp.json")
}

func TestDoctorReportsMintedWiring(t *testing.T) {
	configPath := doctorMintedConfig(t)
	out, errOut, code := runCLI(t, "doctor", "--config", configPath)
	if code != 0 {
		t.Fatalf("doctor exit %d stdout=%s stderr=%s", code, out, errOut)
	}
	for _, want := range []string{
		"lookup_ticket", "support.ticket.lookup@zendesk",
		"purchase_ads", "stage=side_effect",
		"strict_unmapped: off",
		"unmapped hook tools allow",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, out)
		}
	}
}

func TestDoctorStrictConfigNoWarning(t *testing.T) {
	configPath := doctorMintedConfig(t)
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["strict_unmapped"] = true
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	out, _, code := runCLI(t, "doctor", "--config", configPath)
	if code != 0 {
		t.Fatalf("doctor exit %d", code)
	}
	if !strings.Contains(out, "strict_unmapped: on") {
		t.Fatalf("doctor did not report strict on:\n%s", out)
	}
	if strings.Contains(out, "unmapped hook tools allow") {
		t.Fatalf("strict config still warns about allow default:\n%s", out)
	}
}

func TestDoctorRejectsBrokenConfig(t *testing.T) {
	if _, _, code := runCLI(t, "doctor", "--config", filepath.Join(t.TempDir(), "nope.json")); code == 0 {
		t.Fatal("doctor accepted missing config file")
	}
}

func TestDoctorWarnsMissingCredentialEnv(t *testing.T) {
	const varName = "DOCTOR_TEST_TOKEN_UNSET_XYZ"
	if err := os.Unsetenv(varName); err != nil {
		t.Fatal(err)
	}
	configPath := doctorMintedConfig(t)
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["strict_unmapped"] = true
	tools := doc["tools"].([]any)
	tools[0].(map[string]any)["credential_env"] = varName
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	out, _, code := runCLI(t, "doctor", "--config", configPath)
	if code != 0 {
		t.Fatalf("doctor exit %d", code)
	}
	if !strings.Contains(out, varName+" (missing)") {
		t.Fatalf("doctor did not flag missing credential env:\n%s", out)
	}
}
