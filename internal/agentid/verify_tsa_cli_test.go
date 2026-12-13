package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tsaFixturePath(name string) string {
	return filepath.Join("..", "..", "tests", "fixtures", name)
}

func TestVerifyTSACLIValidAndHeadMismatch(t *testing.T) {
	resp := tsaFixturePath("tsa-sectigo-resp.der")
	root := tsaFixturePath("tsa-sectigo-root-ca.pem")
	stdout, errOut, code := runCLI(t, "verify-tsa", "--resp", resp, "--cacert", root)
	if code != 0 {
		t.Fatalf("valid exit=%d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "tsa: valid") {
		t.Fatalf("missing valid verdict:\n%s", stdout)
	}
	// Wrong expected head → imprint mismatch, exit 1.
	_, _, code = runCLI(t, "verify-tsa", "--resp", resp, "--cacert", root,
		"--head", "0000000000000000000000000000000000000000000000000000000000000000")
	if code != 1 {
		t.Fatalf("head-mismatch exit=%d want 1", code)
	}
	// Tampered DER → verification problems, exit 1.
	der, err := os.ReadFile(resp)
	if err != nil {
		t.Fatal(err)
	}
	der[len(der)/2] ^= 0xff
	tampered := filepath.Join(t.TempDir(), "tampered.der")
	if err := os.WriteFile(tampered, der, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, code = runCLI(t, "verify-tsa", "--resp", tampered, "--cacert", root)
	if code != 1 {
		t.Fatalf("tampered exit=%d want 1", code)
	}
}

func TestVerifyTSACLIUsageAndErrors(t *testing.T) {
	resp := tsaFixturePath("tsa-sectigo-resp.der")
	root := tsaFixturePath("tsa-sectigo-root-ca.pem")
	if _, _, code := runCLI(t, "verify-tsa", "--resp", resp); code != 2 {
		t.Fatalf("missing cacert exit=%d want 2", code)
	}
	if _, _, code := runCLI(t, "verify-tsa", "--cacert", root); code != 2 {
		t.Fatalf("missing resp exit=%d want 2", code)
	}
	if _, _, code := runCLI(t, "verify-tsa", "--resp", filepath.Join(t.TempDir(), "nope.der"), "--cacert", root); code != 1 {
		t.Fatalf("missing resp file exit=%d want 1", code)
	}
	// Non-certificate PEM as pinned roots → error, never system roots.
	badPEM := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not a pem\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "verify-tsa", "--resp", resp, "--cacert", badPEM); code != 1 {
		t.Fatalf("bad cacert exit=%d want 1", code)
	}
}
