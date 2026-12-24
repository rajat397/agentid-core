package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type p4cCLISigner struct {
	kid, privPath, pub string
}

func p4cMakeCLISigners(t *testing.T, dir string, kids ...string) ([]p4cCLISigner, string) {
	t.Helper()
	out := make([]p4cCLISigner, 0, len(kids))
	trusted := map[string]string{}
	for _, kid := range kids {
		priv, pub, err := GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		privPath := filepath.Join(dir, kid+".pem")
		if err := os.WriteFile(privPath, priv, 0o600); err != nil {
			t.Fatal(err)
		}
		out = append(out, p4cCLISigner{kid: kid, privPath: privPath, pub: string(pub)})
		trusted[kid] = string(pub)
	}
	data, err := json.Marshal(trusted)
	if err != nil {
		t.Fatal(err)
	}
	trustedPath := filepath.Join(dir, "trusted.json")
	if err := os.WriteFile(trustedPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return out, trustedPath
}

// P4-C (adversarial P2/F11): the shipped CLI can drive every lifecycle store,
// and the records it writes are accepted by the pinned stores the gate loads.
func TestP4CLifecycleCLIOperatorSurface(t *testing.T) {
	dir := t.TempDir()
	signers, trustedPath := p4cMakeCLISigners(t, dir, "k1", "k2", "k3")
	k1, k2 := signers[0], signers[1]
	storeDir := filepath.Join(dir, "lifecycle")

	// Kill switch activate then re-enable with a distinct pinned key.
	stdout, stderr, code := runCLI(t, "lifecycle", "kill-switch", "activate",
		"--dir", storeDir, "--scope", "fleet",
		"--by-kind", "human", "--by-issuer", "https://accounts.example.com", "--by-subject", "alice",
		"--key", k1.privPath, "--kid", k1.kid)
	if code != 0 {
		t.Fatalf("kill-switch activate exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	stdout, stderr, code = runCLI(t, "lifecycle", "kill-switch", "reenable",
		"--dir", storeDir, "--scope", "fleet",
		"--by-kind", "human", "--by-issuer", "https://accounts.example.com", "--by-subject", "bob",
		"--key", k2.privPath, "--kid", k2.kid, "--trusted-keys", trustedPath)
	if code != 0 {
		t.Fatalf("kill-switch reenable exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	trusted, err := LoadLifecycleTrustedKeys(trustedPath)
	if err != nil {
		t.Fatal(err)
	}
	ks := NewKillSwitchStore(storeDir, trusted)
	records := ks.Records()
	if len(records) != 1 || records[0].State != "re_enabled" {
		t.Fatalf("kill-switch records = %+v", records)
	}

	// Break-glass request, dual grant, activate.
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	stdout, stderr, code = runCLI(t, "lifecycle", "break-glass", "request",
		"--dir", storeDir, "--id", "bg-cli", "--scope", "system:meta-ads", "--role", "oncall",
		"--justification", "incident", "--expires-at", expires,
		"--by-kind", "human", "--by-issuer", "https://accounts.example.com", "--by-subject", "requester")
	if code != 0 {
		t.Fatalf("break-glass request exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	stdout, stderr, code = runCLI(t, "lifecycle", "break-glass", "grant",
		"--dir", storeDir, "--id", "bg-cli", "--trusted-keys", trustedPath,
		"--signer", k1.privPath, "--signer-kid", k1.kid, "--identity", "alice",
		"--signer", k2.privPath, "--signer-kid", k2.kid, "--identity", "bob")
	if code != 0 {
		t.Fatalf("break-glass grant exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	stdout, stderr, code = runCLI(t, "lifecycle", "break-glass", "activate",
		"--dir", storeDir, "--id", "bg-cli", "--trusted-keys", trustedPath)
	if code != 0 {
		t.Fatalf("break-glass activate exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	bg := NewBreakGlassStore(storeDir, trusted)
	grant, err := bg.ActiveFor("ad.credit.purchase", "meta-ads", nil, "")
	if err != nil || grant == nil || grant.ID != "bg-cli" || grant.Role != "oncall" {
		t.Fatalf("break-glass grant after CLI = %+v err=%v", grant, err)
	}

	// Recertification record.
	stdout, stderr, code = runCLI(t, "lifecycle", "recert", "record",
		"--dir", storeDir, "--mandate-digest", "digest-cli", "--mandate-version", "1",
		"--decision", "recertified",
		"--by-kind", "human", "--by-issuer", "https://accounts.example.com", "--by-subject", "carol",
		"--key", k1.privPath, "--kid", k1.kid, "--trusted-keys", trustedPath)
	if code != 0 {
		t.Fatalf("recert record exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	rs := NewRecertStore(storeDir, trusted)
	if _, found, err := rs.LastRecertified("digest-cli", 1); err != nil || !found {
		t.Fatalf("recertification record not usable: found=%v err=%v", found, err)
	}
}

// P4-C (adversarial P2/F11): the operator CLI refuses enabling transitions
// without pinned trusted keys.
func TestP4CLifecycleCLIRequiresTrustedKeysForEnable(t *testing.T) {
	dir := t.TempDir()
	signers, _ := p4cMakeCLISigners(t, dir, "k1", "k2")
	storeDir := filepath.Join(dir, "lifecycle")
	if stdout, stderr, code := runCLI(t, "lifecycle", "kill-switch", "activate",
		"--dir", storeDir, "--scope", "fleet",
		"--by-kind", "human", "--by-issuer", "https://accounts.example.com", "--by-subject", "alice",
		"--key", signers[0].privPath, "--kid", signers[0].kid); code != 0 {
		t.Fatalf("activate failed: %d %s %s", code, stdout, stderr)
	}
	_, stderr, code := runCLI(t, "lifecycle", "kill-switch", "reenable",
		"--dir", storeDir, "--scope", "fleet",
		"--by-kind", "human", "--by-issuer", "https://accounts.example.com", "--by-subject", "bob",
		"--key", signers[1].privPath, "--kid", signers[1].kid)
	if code == 0 {
		t.Fatal("re-enable succeeded without --trusted-keys")
	}
	if !strings.Contains(stderr, "pinned") && !strings.Contains(stderr, "trusted") {
		t.Fatalf("re-enable refusal did not name the pin requirement: %s", stderr)
	}
}
