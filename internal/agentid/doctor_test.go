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
	t.Setenv("TRYIT_DOWNSTREAM_TOKEN", "doctor-test-token")
	configPath := doctorMintedConfig(t)
	out, errOut, code := runCLI(t, "doctor", "--config", configPath)
	if code != 0 {
		t.Fatalf("doctor exit %d stdout=%s stderr=%s", code, out, errOut)
	}
	for _, want := range []string{
		"lookup_ticket", "support.ticket.lookup@zendesk",
		"purchase_ads", "stage=side_effect",
		"unmapped: deny (default)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, out)
		}
	}
}

func TestDoctorStrictConfigNoWarning(t *testing.T) {
	t.Setenv("TRYIT_DOWNSTREAM_TOKEN", "doctor-test-token")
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
	if !strings.Contains(out, "unmapped: deny (strict_unmapped)") {
		t.Fatalf("doctor did not report strict on:\n%s", out)
	}
	if strings.Contains(out, "allow_unmapped is on") {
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
	if code != 1 {
		t.Fatalf("doctor exit %d, want 1 (AC-E003 hard fail): %s", code, out)
	}
	if !strings.Contains(out, "AC-E003") || !strings.Contains(out, varName) {
		t.Fatalf("doctor did not list AC-E003 missing credential env:\n%s", out)
	}
	if strings.Contains(out, "doctor-test-token") {
		t.Fatalf("doctor leaked a credential value:\n%s", out)
	}
}
