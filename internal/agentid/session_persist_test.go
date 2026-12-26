package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSessionLeasePersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	provider := func(env string) (string, error) {
		if env == "PERSIST_TOKEN" {
			return "persisted-secret", nil
		}
		return "", os.ErrNotExist
	}
	b1 := NewLeaseBrokerWithDir(dir, provider)
	lease, err := b1.IssueSession("meta-ads", []string{"ad.credit.purchase"}, "PERSIST_TOKEN", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// Secret must not be written to the persistence file.
	data, err := os.ReadFile(filepath.Join(dir, "leases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "persisted-secret") {
		t.Fatal("secret persisted to disk")
	}
	// Restart: fresh broker over same dir resolves via provider.
	b2 := NewLeaseBrokerWithDir(dir, provider)
	got, err := b2.SecretFor(lease.ID, "ad.credit.purchase")
	if err != nil || got != "persisted-secret" {
		t.Fatalf("after restart secret=%q err=%v", got, err)
	}
	// Revoke persists too.
	_, _ = b2.Revoke(lease.ID)
	b3 := NewLeaseBrokerWithDir(dir, provider)
	if _, err := b3.SecretFor(lease.ID, "ad.credit.purchase"); err == nil {
		t.Fatal("revoked lease resolved after restart")
	}
	// RevokeSystem persists.
	lease2, err := b3.IssueSession("meta-ads", []string{"ad.credit.purchase"}, "PERSIST_TOKEN", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_ = b3.RevokeSystem("meta-ads")
	b4 := NewLeaseBrokerWithDir(dir, provider)
	if _, err := b4.SecretFor(lease2.ID, "ad.credit.purchase"); err == nil {
		t.Fatal("system-revoked lease resolved after restart")
	}
	if _, err := b4.IssueSession("meta-ads", []string{"ad.credit.purchase"}, "PERSIST_TOKEN", time.Minute); err == nil {
		t.Fatal("issue after persisted RevokeSystem succeeded")
	}
}

func TestBrokerDirConfigLoads(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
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
	brokerDir := filepath.Join(dir, "broker")
	doc["broker"] = true
	doc["broker_dir"] = brokerDir
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.Broker == nil || wrapper.config.Broker.Dir != brokerDir {
		t.Fatalf("broker dir=%q want %q", brokerDir, wrapper.config.Broker.Dir)
	}
}
