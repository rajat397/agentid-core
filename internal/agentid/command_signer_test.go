package agentid

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestCommandSignerHelperProcess is the re-exec target used as the fake
// HSM helper: it reads the canonical payload from stdin, signs it with the
// dev key from the environment, and prints base64url DER on stdout.
func TestCommandSignerHelperProcess(t *testing.T) {
	if os.Getenv("AGENTID_SIGNER_HELPER") != "1" {
		return
	}
	if sleep := os.Getenv("AGENTID_SIGNER_HELPER_SLEEP"); sleep != "" {
		seconds, _ := strconv.Atoi(sleep)
		time.Sleep(time.Duration(seconds) * time.Second)
	}
	if os.Getenv("AGENTID_SIGNER_HELPER_FAIL") == "1" {
		fmt.Fprintln(os.Stderr, "hsm exploded")
		os.Exit(3)
	}
	keyPEM := os.Getenv("AGENTID_SIGNER_HELPER_KEY")
	priv, err := ParsePrivatePEM([]byte(keyPEM))
	if err != nil {
		os.Exit(4)
	}
	pubPEM, err := PublicPEMFromPrivate(priv)
	if err != nil {
		os.Exit(5)
	}
	signer, err := NewDevSigner([]byte(keyPEM), pubPEM, "helper")
	if err != nil {
		os.Exit(6)
	}
	if os.Getenv("AGENTID_SIGNER_HELPER_GARBAGE") == "1" {
		fmt.Print("not-base64!!!")
		os.Exit(0)
	}
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(7)
	}
	signature, err := signer.SignRaw(data)
	if err != nil {
		os.Exit(8)
	}
	fmt.Print(signature)
	os.Exit(0)
}

func commandSignerArgs(t *testing.T) []string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return []string{exe, "-test.run=TestCommandSignerHelperProcess"}
}

func TestCommandSignerSignsAndVerifies(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTID_SIGNER_HELPER", "1")
	t.Setenv("AGENTID_SIGNER_HELPER_KEY", string(priv))
	signer, err := NewCommandSigner(commandSignerArgs(t), string(pub), "hsm-key")
	if err != nil {
		t.Fatal(err)
	}
	if signer.Kid() != "hsm-key" {
		t.Fatalf("kid = %q", signer.Kid())
	}
	payload := map[string]any{"receipt": "rcp_z", "n": 2}
	signature, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	if signature.Alg != "ES256" || signature.Kid != "hsm-key" {
		t.Fatalf("signature = %+v", signature)
	}
	if !VerifySignature("ES256", string(pub), payload, signature.Value) {
		t.Fatal("helper signature does not verify against the configured public key")
	}
}

func TestCommandSignerErrors(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCommandSigner(nil, string(pub), ""); err == nil {
		t.Fatal("empty argv accepted")
	}
	if _, err := NewCommandSigner(commandSignerArgs(t), "", ""); err == nil {
		t.Fatal("missing public key accepted")
	}
	t.Setenv("AGENTID_SIGNER_HELPER", "1")
	t.Setenv("AGENTID_SIGNER_HELPER_KEY", string(priv))
	failing := []string{os.Args[0], "-test.run=TestCommandSignerHelperProcess"}
	t.Setenv("AGENTID_SIGNER_HELPER_FAIL", "1")
	signer, err := NewCommandSigner(failing, string(pub), "hsm-key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Sign(map[string]any{"x": 1}); err == nil || !strings.Contains(err.Error(), "hsm exploded") {
		t.Fatalf("helper failure not surfaced with stderr: %v", err)
	}
	t.Setenv("AGENTID_SIGNER_HELPER_FAIL", "")
	t.Setenv("AGENTID_SIGNER_HELPER_GARBAGE", "1")
	garbage, err := NewCommandSigner(failing, string(pub), "hsm-key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := garbage.Sign(map[string]any{"x": 1}); err == nil {
		t.Fatal("invalid helper output accepted")
	}
}

func TestCommandSignerConfigLoads(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTID_SIGNER_HELPER", "1")
	t.Setenv("AGENTID_SIGNER_HELPER_KEY", string(priv))
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "hsm.pub.pem")
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := filepath.Join(dir, "mcp.json")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var baseDoc map[string]any
	if err := json.Unmarshal(data, &baseDoc); err != nil {
		t.Fatal(err)
	}
	delete(baseDoc, "signer_key") // custody backends replace the PEM key
	load := func(extra map[string]any) (*MCPWrapper, error) {
		doc := map[string]any{}
		for k, v := range baseDoc {
			doc[k] = v
		}
		for k, v := range extra {
			doc[k] = v
		}
		patched, _ := json.Marshal(doc)
		if err := os.WriteFile(configPath, patched, 0o644); err != nil {
			t.Fatal(err)
		}
		return LoadMCPWrapper(configPath)
	}
	custody := map[string]any{
		"signer_command":        commandSignerArgs(t)[0],
		"signer_command_args":   []string{commandSignerArgs(t)[1]},
		"signer_command_public": pubPath,
		"signer_command_kid":    "hsm-key",
	}
	wrapper, err := load(custody)
	if err != nil {
		t.Fatalf("command signer config rejected: %v", err)
	}
	if wrapper.config.Signer.Kid() != "hsm-key" {
		t.Fatalf("kid = %q", wrapper.config.Signer.Kid())
	}
	// signer_key is mutually exclusive.
	both := map[string]any{"signer_key": filepath.Join(dir, "signer.pem")}
	for k, v := range custody {
		both[k] = v
	}
	if _, err := load(both); err == nil {
		t.Fatal("signer_command + signer_key loaded")
	}
}

func TestCommandSignerRejectsNonP256PublicKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if _, err := NewCommandSigner(commandSignerArgs(t), rsaPEM, "hsm"); err == nil {
		t.Fatal("non-P256 public key accepted (would mint ES256-labeled unverifiable evidence)")
	}
}

func TestCommandSignerTimeout(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTID_SIGNER_HELPER", "1")
	t.Setenv("AGENTID_SIGNER_HELPER_KEY", string(priv))
	t.Setenv("AGENTID_SIGNER_HELPER_SLEEP", "5")
	previous := commandSignerTimeout
	commandSignerTimeout = 200 * time.Millisecond
	t.Cleanup(func() { commandSignerTimeout = previous })
	signer, err := NewCommandSigner(commandSignerArgs(t), string(pub), "hsm-key")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := signer.Sign(map[string]any{"x": 1}); err == nil {
		t.Fatal("sleeping helper did not time out")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timeout took %s, want the bounded 200ms", elapsed)
	}
}
