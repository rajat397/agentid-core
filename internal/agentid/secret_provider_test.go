package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileSecretProvider(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "MY_TOKEN"), []byte("file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := FileSecretProvider(dir)
	got, err := provider("MY_TOKEN")
	if err != nil || got != "file-secret" {
		t.Fatalf("provider = %q, %v", got, err)
	}
	if _, err := provider("MISSING_TOKEN"); err == nil {
		t.Fatal("missing secret file resolved")
	}
	if _, err := provider("../escape"); err == nil {
		t.Fatal("path-traversal env name accepted")
	}
}

func TestChainSecretProviderFallsThrough(t *testing.T) {
	t.Setenv("CHAIN_ENV_TOKEN", "env-secret")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "CHAIN_FILE_TOKEN"), []byte("file-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	chain := ChainSecretProvider(envSecretProvider, FileSecretProvider(dir))
	got, err := chain("CHAIN_ENV_TOKEN")
	if err != nil || got != "env-secret" {
		t.Fatalf("env rung = %q, %v", got, err)
	}
	got, err = chain("CHAIN_FILE_TOKEN")
	if err != nil || got != "file-secret" {
		t.Fatalf("file rung = %q, %v", got, err)
	}
	if _, err := chain("CHAIN_NOWHERE_TOKEN"); err == nil {
		t.Fatal("all-miss chain resolved")
	}
}

func TestCommandSecretProvider(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "get-secret.sh")
	content := "#!/bin/sh\nif [ \"$1\" = \"CMD_TOKEN\" ]; then printf 'cmd-secret'; exit 0; fi\nexit 1\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	provider := CommandSecretProvider(script)
	got, err := provider("CMD_TOKEN")
	if err != nil || got != "cmd-secret" {
		t.Fatalf("command provider = %q, %v", got, err)
	}
	if _, err := provider("BAD;RM"); err == nil {
		t.Fatal("invalid env name accepted by command provider")
	}
	if _, err := provider("OTHER_TOKEN"); err == nil {
		t.Fatal("failing command resolved a secret")
	}
}

func TestBrokerSecretSourceConfigLoads(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	secretDir := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretDir, "TRYIT_DOWNSTREAM_TOKEN"), []byte("from-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "mcp.json")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["broker"] = true
	doc["broker_secret_source"] = "file"
	doc["broker_secret_dir"] = secretDir
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.Broker == nil {
		t.Fatal("broker provider not installed")
	}
	lease, err := wrapper.config.Broker.Issue("meta-ads", "ad.credit.purchase", "TRYIT_DOWNSTREAM_TOKEN", 60*1000000000)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := wrapper.config.Broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action})
	if err != nil || secret != "from-file" {
		t.Fatalf("file-provider secret = %q, %v", secret, err)
	}
	// Unknown source rejected at load.
	doc["broker_secret_source"] = "bogus"
	patched, _ = json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMCPWrapper(configPath); err == nil {
		t.Fatal("unknown broker_secret_source accepted")
	}
	if strings.Contains(configPath, "never") {
		t.Fatal("unreachable")
	}
}
