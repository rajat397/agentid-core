package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func configCheckFixture(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	dir := t.TempDir()
	rootSigner, rootPub := newSigner(t, "root_key")
	_, agentPub := newSigner(t, "agent_key")

	subject := map[string]any{"type": "human", "id": "usr"}
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}},
	}
	delegation, err := CreateDelegation(nil, subject, "agent", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: rootSigner, ActorPublicPEM: agentPub})
	if err != nil {
		t.Fatal(err)
	}
	jsonl, err := CanonicalJSON(delegation.ToMap())
	if err != nil {
		t.Fatal(err)
	}
	delegationsPath := filepath.Join(dir, "delegations.jsonl")
	if err := os.WriteFile(delegationsPath, append(jsonl, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	profilePath := filepath.Join(dir, "profile.json")
	profileDoc := map[string]any{
		"iss": "https://issuer.example", "max_clock_skew": 60, "max_pop_window": 300,
		"max_token_lifetime": 900, "max_status_age": 60, "max_chain_length": 3,
		"predicates":     []any{"eq", "in", "max", "min", "window", "sum_max", "cosign_above"},
		"signature_algs": []any{"ES256"},
	}
	profileJSON, err := json.Marshal(profileDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profilePath, profileJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	signerPrivPEM, err := signerPrivatePEM(t)
	if err != nil {
		t.Fatal(err)
	}
	rootKeyPath := filepath.Join(dir, "root.pem")
	signerKeyPath := filepath.Join(dir, "signer.pem")
	if err := os.WriteFile(rootKeyPath, rootPub, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signerKeyPath, signerPrivPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	config := map[string]any{
		"mode":        "enforce",
		"fleet":       "test",
		"delegations": delegationsPath,
		"profile":     profilePath,
		"root_key":    rootKeyPath,
		"signer_key":  signerKeyPath,
		"tools": []any{map[string]any{
			"name": "buy_ads", "action": "ad.credit.purchase", "system": "meta-ads",
			"resource_type": "ad_credit_account", "stage": "side_effect",
			"provenance": "trusted", "credential_env": "META_ADS_TOKEN", "effect": "spend",
			"allowed_args":      []any{"amount", "currency"},
			"downstream_url":    "https://example.invalid/tools/purchase",
			"downstream_method": "POST",
		}},
	}
	if mutate != nil {
		mutate(config)
	}
	configJSON, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(configPath, configJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath
}

func signerPrivatePEM(t *testing.T) ([]byte, error) {
	t.Helper()
	priv, _, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	return priv, nil
}

func TestConfigCheckAcceptsValidConfig(t *testing.T) {
	path := configCheckFixture(t, nil)
	out, errOut, code := runCLI(t, "config", "check", "--file", path)
	if code != 0 {
		t.Fatalf("exit %d: stdout=%s stderr=%s", code, out, errOut)
	}
	if !strings.Contains(out, "config ok") {
		t.Fatalf("missing confirmation: %q", out)
	}
}

func TestConfigCheckNamesBadMappingField(t *testing.T) {
	path := configCheckFixture(t, func(config map[string]any) {
		tools := AsMap(config["tools"].([]any)[0])
		delete(tools, "system")
		tools["name"] = "broken_tool"
	})
	out, errOut, code := runCLI(t, "config", "check", "--file", path)
	if code == 0 {
		t.Fatalf("expected failure, got: %s", out)
	}
	combined := out + errOut
	if !strings.Contains(combined, "broken_tool") || !strings.Contains(combined, "system") {
		t.Fatalf("error does not name tool and field: %q", combined)
	}
}

func TestConfigCheckRejectsInvalidConfigs(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "missing.json")
	valid := func() map[string]any {
		raw, err := os.ReadFile(configCheckFixture(t, nil))
		if err != nil {
			t.Fatal(err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	writeTemp := func(t *testing.T, raw map[string]any) string {
		t.Helper()
		data, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "mcp.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tests := []struct {
		name     string
		mutate   func(map[string]any)
		expected []string
	}{
		{"bad mode", func(r map[string]any) { r["mode"] = "yolo" }, []string{"mode", "enforce or shadow"}},
		{"empty tools", func(r map[string]any) { r["tools"] = []any{} }, []string{"tools", "at least one"}},
		{"missing name", func(r map[string]any) { delete(AsMap(r["tools"].([]any)[0]), "name") }, []string{"name", "is required"}},
		{"missing action", func(r map[string]any) { delete(AsMap(r["tools"].([]any)[0]), "action") }, []string{"action", "is required"}},
		{"missing system", func(r map[string]any) { delete(AsMap(r["tools"].([]any)[0]), "system") }, []string{"system", "is required"}},
		{"missing resource_type", func(r map[string]any) { delete(AsMap(r["tools"].([]any)[0]), "resource_type") }, []string{"resource_type", "is required"}},
		{"missing stage", func(r map[string]any) { delete(AsMap(r["tools"].([]any)[0]), "stage") }, []string{"stage", "is required"}},
		{"missing provenance", func(r map[string]any) { delete(AsMap(r["tools"].([]any)[0]), "provenance") }, []string{"provenance", "is required"}},
		{"missing credential_env", func(r map[string]any) { delete(AsMap(r["tools"].([]any)[0]), "credential_env") }, []string{"credential_env", "is required"}},
		{"bad stage", func(r map[string]any) { AsMap(r["tools"].([]any)[0])["stage"] = "nuke" }, []string{"stage", "plan, read, write, side_effect"}},
		{"bad provenance", func(r map[string]any) { AsMap(r["tools"].([]any)[0])["provenance"] = "maybe" }, []string{"provenance", "trusted or untrusted"}},
		{"bad credential env", func(r map[string]any) { AsMap(r["tools"].([]any)[0])["credential_env"] = "9BAD/NAME" }, []string{"credential_env", "environment variable name"}},
		{"empty allowed args", func(r map[string]any) { AsMap(r["tools"].([]any)[0])["allowed_args"] = []any{} }, []string{"allowed_args", "must not be empty"}},
		{"missing allowed args", func(r map[string]any) { delete(AsMap(r["tools"].([]any)[0]), "allowed_args") }, []string{"allowed_args", "must not be empty"}},
		{"blank allowed arg", func(r map[string]any) { AsMap(r["tools"].([]any)[0])["allowed_args"] = []any{"amount", ""} }, []string{"allowed_args", "empty names"}},
		{"missing downstream url", func(r map[string]any) { delete(AsMap(r["tools"].([]any)[0]), "downstream_url") }, []string{"downstream_url", "side_effect"}},
		{"missing delegations path", func(r map[string]any) { delete(r, "delegations") }, []string{"delegations", "file path required"}},
		{"missing profile path", func(r map[string]any) { delete(r, "profile") }, []string{"profile", "file path required"}},
		{"missing root key path", func(r map[string]any) { delete(r, "root_key") }, []string{"root_key", "file path required"}},
		{"missing signer key path", func(r map[string]any) { delete(r, "signer_key") }, []string{"signer_key", "file path required"}},
		{"unreadable delegations file", func(r map[string]any) { r["delegations"] = missingPath }, []string{"delegations", "cannot read file"}},
		{"unreadable profile file", func(r map[string]any) { r["profile"] = missingPath }, []string{"profile", "cannot read file"}},
		{"unreadable root key file", func(r map[string]any) { r["root_key"] = missingPath }, []string{"root_key", "cannot read file"}},
		{"unreadable signer key file", func(r map[string]any) { r["signer_key"] = missingPath }, []string{"signer_key", "cannot read file"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := valid()
			tc.mutate(raw)
			out, errOut, code := runCLI(t, "config", "check", "--file", writeTemp(t, raw))
			if code == 0 {
				t.Fatalf("expected failure, got: %s", out)
			}
			combined := out + errOut
			for _, want := range tc.expected {
				if !strings.Contains(combined, want) {
					t.Fatalf("missing %q in %q", want, combined)
				}
			}
		})
	}
	_, errOut, code := runCLI(t, "config", "check", "--file", filepath.Join(t.TempDir(), "missing.json"))
	if code == 0 || !strings.Contains(errOut, "config invalid: config file") {
		t.Fatalf("missing file should fail naming the config file: %d %q", code, errOut)
	}

	badJSONPath := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badJSONPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, errOut, code = runCLI(t, "config", "check", "--file", badJSONPath)
	if code == 0 || !strings.Contains(errOut, "config invalid: config file: invalid JSON") {
		t.Fatalf("bad JSON should fail naming the config file: %d %q", code, errOut)
	}
}

func TestConfigCheckAcceptsBarePositionalPath(t *testing.T) {
	path := configCheckFixture(t, nil)
	out, errOut, code := runCLI(t, "config", "check", path)
	if code != 0 {
		t.Fatalf("exit %d: stdout=%s stderr=%s", code, out, errOut)
	}
	if !strings.Contains(out, "config ok") {
		t.Fatalf("missing confirmation: %q", out)
	}
}

func TestConfigCheckRejectsFlagAsValue(t *testing.T) {
	path := configCheckFixture(t, nil)
	for _, args := range [][]string{
		{"config", "check", "--file", "--config"},
		{"config", "check", "--file", path, "--config", path},
		{"config", "check", "--file", path, "--file", path},
		{"config", "check", "--config", path, "--file", path},
	} {
		out, errOut, code := runCLI(t, args...)
		if code == 0 || out != "" || errOut != "usage: agentid config check [--file|--config] <mcp.json>\n" {
			t.Fatalf("expected exact usage-only error for %v: %d %q %q", args, code, out, errOut)
		}
	}
}

func TestConfigCheckAcceptsConfigFlagAlias(t *testing.T) {
	path := configCheckFixture(t, nil)
	out, errOut, code := runCLI(t, "config", "check", "--config", path)
	if code != 0 {
		t.Fatalf("exit %d: stdout=%s stderr=%s", code, out, errOut)
	}
	if !strings.Contains(out, "config ok") {
		t.Fatalf("missing confirmation: %q", out)
	}
}

func TestConfigCheckRequiresSubcommand(t *testing.T) {
	for _, args := range [][]string{
		{"config"}, {"config", "check"}, {"config", "check", "--file"},
		{"config", "check", "mcp.json", "extra"},
		{"config", "check", "--file", "x", "extra"},
		{"config", "check", "--file", "a", "--config", "a"},
		{"config", "check", "--config", "a", "--file", "a"},
		{"config", "check", "--file", "--config", "a"},
	} {
		out, errOut, code := runCLI(t, args...)
		if code == 0 || out != "" || errOut != "usage: agentid config check [--file|--config] <mcp.json>\n" {
			t.Fatalf("expected exact usage-only error for %v: %d %q %q", args, code, out, errOut)
		}
	}
	for _, args := range [][]string{
		{"config", "check", "--file=x"},
		{"config", "check", "a", "b"},
		{"config", "check", "--file", "x", "extra"},
		{"config", "check", "--file"},
		{"config", "check", "-x"},
	} {
		out, errOut, code := runCLI(t, args...)
		if code == 0 || out != "" || errOut != "usage: agentid config check [--file|--config] <mcp.json>\n" {
			t.Fatalf("expected exact usage-only error for %v: %d %q %q", args, code, out, errOut)
		}
	}
}
