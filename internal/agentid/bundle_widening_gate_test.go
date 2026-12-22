package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// compilePredecessorWithSigners compiles a mandate against its predecessor,
// naming the trusted mandate signers and (optionally) the bundle signers.
// With no bundle signers the dev compile signer is the only bundle signer.
func compilePredecessorWithSigners(t *testing.T, mandatePath, predecessorPath string, trustedPubs, bundleSigners []string) (outDir, stderr string, code int) {
	t.Helper()
	outDir = t.TempDir()
	args := []string{"compile", "--mandate", mandatePath, "--out", outDir, "--predecessor", predecessorPath}
	for _, pub := range trustedPubs {
		args = append(args, "--trusted-signer", pub)
	}
	for _, key := range bundleSigners {
		args = append(args, "--bundle-signer", key)
	}
	_, stderr, code = runCLI(t, args...)
	return outDir, stderr, code
}

// compileWideningBundle compiles a widening change signed by the owner and the
// approver, with both keys also signing the bundle policy. It is the positive
// fixture for the gate-side P1-R07 checks.
func compileWideningBundle(t *testing.T) (outDir string, fixture dualSignFixture) {
	t.Helper()
	f := newDualSignFixture(t, wideningAddsGrant)
	signed := signMandateFile(t, f.nextPath, f.ownerPriv, f.approverPriv)
	outDir, stderr, code := compilePredecessorWithSigners(t, signed, f.prevPath,
		[]string{f.ownerPub, f.approverPub}, []string{f.ownerPriv, f.approverPriv})
	if code != 0 {
		t.Fatalf("widening mandate with two distinct bundle signers rejected: %s", stderr)
	}
	return outDir, f
}

// TestWideningVerdictIsSignedAndBundleIsDualSigned is the positive half of the
// gate-side P1-R07 re-check: the widening verdict lives inside the signed
// bundle policy, and the bundle that installs it carries two signatures from
// distinct keys.
func TestWideningVerdictIsSignedAndBundleIsDualSigned(t *testing.T) {
	outDir, _ := compileWideningBundle(t)
	wrapper, err := LoadMCPWrapper(filepath.Join(outDir, "mcp.json"))
	if err != nil {
		t.Fatalf("widening bundle does not load: %v", err)
	}
	if got := wrapper.bundlePolicy["widening"]; got != true {
		t.Fatalf("signed policy widening = %v, want true (the gate must see the verdict inside the signed body)", got)
	}
	bundle := readJSONDoc(t, filepath.Join(outDir, "bundle.json"))
	signatures := signaturesFromMap(bundle["signatures"])
	if len(signatures) != 2 {
		t.Fatalf("widening bundle signatures = %d, want 2", len(signatures))
	}
	if signatures[0].Kid == signatures[1].Kid {
		t.Fatalf("widening bundle signatures share kid %q", signatures[0].Kid)
	}
	cfg := readJSONDoc(t, filepath.Join(outDir, "mcp.json"))
	keys, _ := cfg["bundle_trusted_keys"].([]any)
	if len(keys) != 2 {
		t.Fatalf("widening mcp.json trusted bundle keys = %d, want 2", len(keys))
	}
}

// TestGateRefusesWideningBundleWithoutTwoDistinctSignatures is the negative
// half of the gate-side P1-R07 re-check: the signed verdict is trusted only
// together with two distinct bundle signatures. It never re-derives the
// widening delta (the predecessor mandate is not present at the gate).
func TestGateRefusesWideningBundleWithoutTwoDistinctSignatures(t *testing.T) {
	outDir, _ := compileWideningBundle(t)
	configPath := filepath.Join(outDir, "mcp.json")
	bundlePath := filepath.Join(outDir, "bundle.json")
	original, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("one signature is refused", func(t *testing.T) {
		doc := readJSONDoc(t, bundlePath)
		signatures := signaturesFromMap(doc["signatures"])
		if len(signatures) != 2 {
			t.Fatalf("fixture signatures = %d, want 2", len(signatures))
		}
		doc["signatures"] = signaturesToMap(signatures[:1])
		writeJSONDoc(t, bundlePath, doc)
		defer os.WriteFile(bundlePath, original, 0o644)
		_, err := LoadMCPWrapper(configPath)
		if err == nil || !strings.Contains(err.Error(), "MD-E006") {
			t.Fatalf("widening bundle with one signature load error = %v, want MD-E006", err)
		}
	})

	t.Run("the same key twice is refused", func(t *testing.T) {
		doc := readJSONDoc(t, bundlePath)
		signatures := signaturesFromMap(doc["signatures"])
		if len(signatures) != 2 {
			t.Fatalf("fixture signatures = %d, want 2", len(signatures))
		}
		doc["signatures"] = signaturesToMap([]Signature{signatures[0], signatures[0]})
		writeJSONDoc(t, bundlePath, doc)
		defer os.WriteFile(bundlePath, original, 0o644)
		_, err := LoadMCPWrapper(configPath)
		if err == nil || !strings.Contains(err.Error(), "MD-E007") {
			t.Fatalf("widening bundle signed twice by the same key load error = %v, want MD-E007", err)
		}
	})
}

// TestCompileRefusesWideningWithoutDistinctBundleSigners keeps the compile
// side of the gate rule honest: a widening bundle that could never install is
// refused before any artifact is written.
func TestCompileRefusesWideningWithoutDistinctBundleSigners(t *testing.T) {
	cases := []struct {
		name          string
		bundleSigners func(dualSignFixture) []string
		want          string
	}{
		{"one bundle signer", func(f dualSignFixture) []string { return []string{f.ownerPriv} }, "MD-E006"},
		{"the same bundle signer twice", func(f dualSignFixture) []string { return []string{f.ownerPriv, f.ownerPriv} }, "MD-E007"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newDualSignFixture(t, wideningAddsGrant)
			signed := signMandateFile(t, f.nextPath, f.ownerPriv, f.approverPriv)
			_, stderr, code := compilePredecessorWithSigners(t, signed, f.prevPath,
				[]string{f.ownerPub, f.approverPub}, c.bundleSigners(f))
			if code == 0 {
				t.Fatal("widening mandate compiled without a distinct bundle signer pair")
			}
			if !strings.Contains(stderr, c.want) {
				t.Fatalf("error does not name %s: %s", c.want, stderr)
			}
		})
	}
}
