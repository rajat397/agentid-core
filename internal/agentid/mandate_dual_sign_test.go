package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mintSignerKey mints one dev signer key pair through the real CLI.
func mintSignerKey(t *testing.T) (privPath, pubPath string) {
	t.Helper()
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	return filepath.Join(dir, "signer.pem"), filepath.Join(dir, "root.pem")
}

// writeMandateDoc writes one mandate map to dir/name.json.
func writeMandateDoc(t *testing.T, dir, name string, m map[string]any) string {
	t.Helper()
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// dualSignFixture writes a version-1 predecessor and a version-2 successor
// chained to it (same mandate, prev_version_hash = predecessor digest), and
// mints two independent signer keys. shape optionally rewrites the successor
// map before it is written (e.g. to widen or narrow it).
type dualSignFixture struct {
	prevPath, nextPath        string
	ownerPriv, ownerPub       string
	approverPriv, approverPub string
}

func newDualSignFixture(t *testing.T, shape func(map[string]any)) dualSignFixture {
	t.Helper()
	dir := t.TempDir()
	prevPath := writeMandateDoc(t, dir, "prev.json", v1Mandate(nil))
	prevMan := v1MandateStruct(t, nil)
	_, prevHash, err := canonicalMandateDigest(prevMan)
	if err != nil {
		t.Fatal(err)
	}
	next := v1Mandate(map[string]any{"version": 2, "prev_version_hash": prevHash})
	if shape != nil {
		shape(next)
	}
	nextPath := writeMandateDoc(t, dir, "next.json", next)
	ownerPriv, ownerPub := mintSignerKey(t)
	approverPriv, approverPub := mintSignerKey(t)
	return dualSignFixture{
		prevPath: prevPath, nextPath: nextPath,
		ownerPriv: ownerPriv, ownerPub: ownerPub,
		approverPriv: approverPriv, approverPub: approverPub,
	}
}

// wideningAddsGrant is a successor shape that adds one exact grant: a widening.
func wideningAddsGrant(m map[string]any) {
	m["allow"] = map[string]any{"permissions": []any{
		map[string]any{"effect": "write", "action": "refund", "system": "zendesk"},
		map[string]any{"effect": "spend", "action": "ad.credit.purchase", "system": "meta-ads"},
	}}
}

// compileWithPredecessor runs the real compile CLI against a predecessor.
func compileWithPredecessor(t *testing.T, mandatePath, predecessorPath string, trustedPubs ...string) (outDir, stderr string, code int) {
	t.Helper()
	outDir = t.TempDir()
	args := []string{"compile", "--mandate", mandatePath, "--out", outDir, "--predecessor", predecessorPath}
	for _, pub := range trustedPubs {
		args = append(args, "--trusted-signer", pub)
	}
	_, stderr, code = runCLI(t, args...)
	return outDir, stderr, code
}

func readBundle(t *testing.T, outDir string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(outDir, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	var bundle map[string]any
	if err := json.Unmarshal(data, &bundle); err != nil {
		t.Fatal(err)
	}
	return bundle
}

// TestWideningRequiresTwoDistinctSignatures is the P1-R07 acceptance suite:
// a widening change never installs on one signature or on the same signer
// twice, installs on two distinct authorized signatures, and a tampered
// second signature rejects.
func TestWideningRequiresTwoDistinctSignatures(t *testing.T) {
	t.Run("one signature is rejected", func(t *testing.T) {
		f := newDualSignFixture(t, wideningAddsGrant)
		signed := signMandateFile(t, f.nextPath, f.ownerPriv)
		_, stderr, code := compileWithPredecessor(t, signed, f.prevPath, f.ownerPub, f.approverPub)
		if code == 0 {
			t.Fatal("widening mandate with one signature installed")
		}
		if !strings.Contains(stderr, "MD-E006") {
			t.Fatalf("error does not name MD-E006: %s", stderr)
		}
	})

	t.Run("unsigned widening is rejected", func(t *testing.T) {
		f := newDualSignFixture(t, wideningAddsGrant)
		_, stderr, code := compileWithPredecessor(t, f.nextPath, f.prevPath, f.ownerPub, f.approverPub)
		if code == 0 {
			t.Fatal("unsigned widening mandate installed")
		}
		if !strings.Contains(stderr, "MD-E006") {
			t.Fatalf("error does not name MD-E006: %s", stderr)
		}
	})

	t.Run("same signer twice is a compile error", func(t *testing.T) {
		f := newDualSignFixture(t, wideningAddsGrant)
		signed := signMandateFile(t, f.nextPath, f.ownerPriv, f.ownerPriv)
		_, stderr, code := compileWithPredecessor(t, signed, f.prevPath, f.ownerPub, f.approverPub)
		if code == 0 {
			t.Fatal("widening mandate signed twice by the same key installed")
		}
		if !strings.Contains(stderr, "MD-E007") {
			t.Fatalf("error does not name MD-E007: %s", stderr)
		}
	})

	t.Run("two distinct signatures install", func(t *testing.T) {
		f := newDualSignFixture(t, wideningAddsGrant)
		signed := signMandateFile(t, f.nextPath, f.ownerPriv, f.approverPriv)
		// The same two parties sign the bundle policy that records the
		// verdict, so the gate can verify two distinct bundle signatures.
		outDir, stderr, code := compilePredecessorWithSigners(t, signed, f.prevPath,
			[]string{f.ownerPub, f.approverPub}, []string{f.ownerPriv, f.approverPriv})
		if code != 0 {
			t.Fatalf("widening mandate with two distinct signatures rejected: %s", stderr)
		}
		if bundle := readBundle(t, outDir); len(AsSlice(bundle["widening_reasons"])) == 0 {
			t.Fatal("widening bundle records no widening_reasons")
		}
		wrapper, err := LoadMCPWrapper(filepath.Join(outDir, "mcp.json"))
		if err != nil {
			t.Fatalf("widening bundle does not load: %v", err)
		}
		if wrapper.bundlePolicy["widening"] != true {
			t.Fatalf("signed policy widening=%v want true", wrapper.bundlePolicy["widening"])
		}
	})

	t.Run("tampered second signature rejects", func(t *testing.T) {
		f := newDualSignFixture(t, wideningAddsGrant)
		signed := signMandateFile(t, f.nextPath, f.ownerPriv, f.approverPriv)
		data, err := os.ReadFile(signed)
		if err != nil {
			t.Fatal(err)
		}
		var env map[string]any
		if err := json.Unmarshal(data, &env); err != nil {
			t.Fatal(err)
		}
		signatures, ok := env["signatures"].([]any)
		if !ok || len(signatures) < 2 {
			t.Fatalf("signed envelope signatures=%v want two", env["signatures"])
		}
		second := signatures[1].(map[string]any)
		value := second["value"].(string)
		// Flip the first base64url character: the last one can carry only
		// padding bits, so a last-character edit may leave DER unchanged.
		replacement := "A"
		if value[0] == 'A' {
			replacement = "B"
		}
		second["value"] = replacement + value[1:]
		patched, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(signed, patched, 0o644); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := compileWithPredecessor(t, signed, f.prevPath, f.ownerPub, f.approverPub)
		if code == 0 {
			t.Fatal("widening mandate with a tampered second signature installed")
		}
		if !strings.Contains(stderr, "signature") {
			t.Fatalf("error does not name the signature: %s", stderr)
		}
	})
}

// TestNonWideningChangeKeepsSingleSignature: a narrowing change (shorter
// expiry) still installs with one signature.
func TestNonWideningChangeKeepsSingleSignature(t *testing.T) {
	f := newDualSignFixture(t, func(m map[string]any) {
		m["expires_at"] = "2029-01-01T00:00:00Z"
	})
	signed := signMandateFile(t, f.nextPath, f.ownerPriv)
	outDir, stderr, code := compileWithPredecessor(t, signed, f.prevPath, f.ownerPub)
	if code != 0 {
		t.Fatalf("narrowing mandate with one signature rejected: %s", stderr)
	}
	if bundle := readBundle(t, outDir); len(AsSlice(bundle["widening_reasons"])) != 0 {
		t.Fatalf("narrowing bundle records widening_reasons: %v", bundle["widening_reasons"])
	}
	wrapper, err := LoadMCPWrapper(filepath.Join(outDir, "mcp.json"))
	if err != nil {
		t.Fatalf("narrowing bundle does not load: %v", err)
	}
	if _, widening := wrapper.bundlePolicy["widening"]; widening {
		t.Fatal("signed policy of a narrowing change carries widening")
	}
}

// TestMandateVersionChainMismatchRejected: a rewritten predecessor hash is
// rejected before any widening decision (P1-R08, MD-E009).
func TestMandateVersionChainMismatchRejected(t *testing.T) {
	f := newDualSignFixture(t, func(m map[string]any) {
		m["prev_version_hash"] = strings.Repeat("0", 64)
	})
	signed := signMandateFile(t, f.nextPath, f.ownerPriv, f.approverPriv)
	_, stderr, code := compileWithPredecessor(t, signed, f.prevPath, f.ownerPub, f.approverPub)
	if code == 0 {
		t.Fatal("mandate with a broken version chain installed")
	}
	if !strings.Contains(stderr, "MD-E009") {
		t.Fatalf("error does not name MD-E009: %s", stderr)
	}
}

// TestSignedEnvelopeCarriesSignatureList pins the multi-signature envelope
// shape: a list of {alg, kid, value} entries, no singular signature field.
func TestSignedEnvelopeCarriesSignatureList(t *testing.T) {
	mandatePath, _, signerPath, _ := signFixture(t)
	out := signMandateFile(t, mandatePath, signerPath)
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]any
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	if _, has := env["signature"]; has {
		t.Fatal("envelope still carries a singular signature field")
	}
	signatures, ok := env["signatures"].([]any)
	if !ok || len(signatures) != 1 {
		t.Fatalf("envelope signatures=%v want one-entry list", env["signatures"])
	}
	entry := signatures[0].(map[string]any)
	for _, field := range []string{"alg", "kid", "value"} {
		if entry[field] == nil || entry[field] == "" {
			t.Fatalf("signature entry missing %q: %v", field, entry)
		}
	}
}
