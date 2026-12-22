package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func signFixture(t *testing.T) (mandatePath, toolsPath, signerPath, rootPath string) {
	t.Helper()
	mandatePath, toolsPath = compileFixtures(t, "http://127.0.0.1:19998/")
	keyDir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", keyDir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	return mandatePath, toolsPath, filepath.Join(keyDir, "signer.pem"), filepath.Join(keyDir, "root.pem")
}

// signMandateFile signs mandatePath with every given signer key through the
// real CLI and returns the signed envelope path. Multiple signers append
// multiple signatures over the same canonical body (P1-R07).
func signMandateFile(t *testing.T, mandatePath string, signerPaths ...string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "mandate.signed.json")
	args := []string{"sign", "--mandate", mandatePath}
	for _, signer := range signerPaths {
		args = append(args, "--signer", signer)
	}
	args = append(args, "--out", out)
	stdout, errOut, code := runCLI(t, args...)
	if code != 0 {
		t.Fatalf("sign exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	return out
}

func TestSignThenCompileRequireSigned(t *testing.T) {
	mandatePath, toolsPath, signerPath, rootPath := signFixture(t)
	signed := signMandateFile(t, mandatePath, signerPath)
	out := t.TempDir()
	stdout, errOut, code := runCLI(t, "compile", "--mandate", signed, "--tools", toolsPath, "--out", out,
		"--require-signed", "--trusted-signer", rootPath)
	if code != 0 {
		t.Fatalf("compile --require-signed exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if _, err := LoadMCPWrapper(filepath.Join(out, "mcp.json")); err != nil {
		t.Fatalf("signed-compile bundle does not load: %v", err)
	}
	bundleData, err := os.ReadFile(filepath.Join(out, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	var bundle map[string]any
	if err := json.Unmarshal(bundleData, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle["mandate_signed"] != true {
		t.Fatalf("bundle mandate_signed=%v want true", bundle["mandate_signed"])
	}
}

func TestCompileRequireSignedRejectsUnsigned(t *testing.T) {
	mandatePath, toolsPath, _, rootPath := signFixture(t)
	if _, _, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--out", t.TempDir(), "--require-signed", "--trusted-signer", rootPath); code == 0 {
		t.Fatal("unsigned mandate accepted under --require-signed")
	}
}

func TestCompileRequireSignedRejectsTampered(t *testing.T) {
	mandatePath, toolsPath, signerPath, rootPath := signFixture(t)
	signed := signMandateFile(t, mandatePath, signerPath)
	data, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]any
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	env["mandate"].(map[string]any)["agent_id"] = "attacker-agent"
	patched, _ := json.Marshal(env)
	if err := os.WriteFile(signed, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "compile", "--mandate", signed, "--tools", toolsPath,
		"--out", t.TempDir(), "--require-signed", "--trusted-signer", rootPath); code == 0 {
		t.Fatal("tampered signed mandate accepted")
	}
}

func TestCompileRequireSignedRejectsWrongKey(t *testing.T) {
	mandatePath, toolsPath, signerPath, _ := signFixture(t)
	signed := signMandateFile(t, mandatePath, signerPath)
	otherDir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", otherDir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	if _, _, code := runCLI(t, "compile", "--mandate", signed, "--tools", toolsPath,
		"--out", t.TempDir(), "--require-signed", "--trusted-signer", filepath.Join(otherDir, "root.pem")); code == 0 {
		t.Fatal("wrong trusted key accepted")
	}
}

func TestSignedAndUnsignedDigestsMatch(t *testing.T) {
	mandatePath, toolsPath, signerPath, rootPath := signFixture(t)
	signed := signMandateFile(t, mandatePath, signerPath)
	digestOf := func(mandate string, extra ...string) string {
		out := t.TempDir()
		args := append([]string{"compile", "--mandate", mandate, "--tools", toolsPath, "--out", out}, extra...)
		if _, errOut, code := runCLI(t, args...); code != 0 {
			t.Fatalf("compile %s exit %d stderr=%s", mandate, code, errOut)
		}
		data, err := os.ReadFile(filepath.Join(out, "bundle.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		d, _ := doc["bundle_digest"].(string)
		return d
	}
	plain := digestOf(mandatePath)
	signedDigest := digestOf(signed, "--require-signed", "--trusted-signer", rootPath)
	if plain == "" || plain != signedDigest {
		t.Fatalf("signed/unsigned digest mismatch: plain=%q signed=%q", plain, signedDigest)
	}
	if !strings.Contains(plain, "") {
		t.Fatal("unreachable")
	}
}
