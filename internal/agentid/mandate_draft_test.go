package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// trustFreeV1Draft is a v1 draft with no trust fields at all: the policy a
// generator can produce before an operator supplies trust. It is the input
// that distinguishes policy validity from installability.
func trustFreeV1Draft() map[string]any {
	return generatedV1Draft(map[string]any{
		"approver_registry": nil,
		"trust_source":      nil,
		"principal":         map[string]any{"kind": "human", "subject": "operator"},
	})
}

// writeTrustBaseline writes the operator baseline as JSON and returns its path.
func writeTrustBaseline(t *testing.T, baseline *TrustBaseline) string {
	t.Helper()
	data, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "trust-baseline.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// compileDraftDir compiles a mandate through the real CLI in draft mode and
// returns the output directory. A nil baseline adds no --trust-baseline flag.
func compileDraftDir(t *testing.T, m map[string]any, baseline *TrustBaseline) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	args := []string{"compile", "--mandate", writeMandateDoc(t, t.TempDir(), "mandate.json", m), "--out", out, "--draft"}
	if baseline != nil {
		args = append(args, "--trust-baseline", writeTrustBaseline(t, baseline))
	}
	stdout, stderr, code := runCLI(t, args...)
	if code != 0 {
		t.Fatalf("compile --draft exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	return out
}

// TestCompileDraftWithoutTrustIsNonInstallable is acceptance (a): a trust-free
// v1 mandate is policy-valid, so draft mode compiles it, and the output says
// explicitly that it must not be installed.
func TestCompileDraftWithoutTrustIsNonInstallable(t *testing.T) {
	out := compileDraftDir(t, trustFreeV1Draft(), nil)
	bundle := readJSONDoc(t, filepath.Join(out, "bundle.json"))
	if installable, ok := bundle["installable"]; !ok || installable != false {
		t.Fatalf("bundle installable = %v (present %v), want an explicit false", installable, ok)
	}
	cfg := readJSONDoc(t, filepath.Join(out, "mcp.json"))
	if installable, ok := cfg["installable"]; !ok || installable != false {
		t.Fatalf("mcp.json installable = %v (present %v), want an explicit false", installable, ok)
	}
}

// TestGateRefusesNonInstallableDraft is acceptance (b): the gate refuses the
// draft output, and the marker is bound by the signed bundle policy - dropping
// it from mcp.json still refuses through the bundle, and flipping it in
// bundle.json fails the digest.
func TestGateRefusesNonInstallableDraft(t *testing.T) {
	out := compileDraftDir(t, trustFreeV1Draft(), nil)
	configPath := filepath.Join(out, "mcp.json")
	if _, err := LoadMCPWrapper(configPath); err == nil || !strings.Contains(err.Error(), "not installable") {
		t.Fatalf("gate load error = %v, want a not-installable refusal", err)
	}

	cfg := readJSONDoc(t, configPath)
	delete(cfg, "installable")
	writeJSONDoc(t, configPath, cfg)
	if _, err := LoadMCPWrapper(configPath); err == nil || !strings.Contains(err.Error(), "not installable") {
		t.Fatalf("bundle marker load error = %v, want a not-installable refusal", err)
	}

	bundlePath := filepath.Join(out, "bundle.json")
	bundle := readJSONDoc(t, bundlePath)
	bundle["installable"] = true
	writeJSONDoc(t, bundlePath, bundle)
	if _, err := LoadMCPWrapper(configPath); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("flipped marker load error = %v, want a bundle digest mismatch", err)
	}
}

// TestCompileWithoutDraftRequiresInstallable is acceptance (c): the default
// compile path still refuses the same trust-free mandate.
func TestCompileWithoutDraftRequiresInstallable(t *testing.T) {
	mandatePath := writeMandateDoc(t, t.TempDir(), "mandate.json", trustFreeV1Draft())
	_, stderr, code := runCLI(t, "compile", "--mandate", mandatePath, "--out", filepath.Join(t.TempDir(), "out"))
	if code != 1 || !strings.Contains(stderr, "not installable") {
		t.Fatalf("compile exit %d stderr=%s, want exit 1 naming not installable", code, stderr)
	}
}

// TestDraftWithInheritedTrustIsInstallable is acceptance (d): draft mode does
// not weaken the baseline checks. Inherited trust that matches the operator
// baseline is installable, so the gate loads it.
func TestDraftWithInheritedTrustIsInstallable(t *testing.T) {
	out := compileDraftDir(t, generatedV1Draft(nil), testTrustBaseline())
	bundle := readJSONDoc(t, filepath.Join(out, "bundle.json"))
	if installable, ok := bundle["installable"]; ok && installable == false {
		t.Fatalf("bundle of a fully trusted draft is marked non-installable")
	}
	if _, err := LoadMCPWrapper(filepath.Join(out, "mcp.json")); err != nil {
		t.Fatalf("installable draft refused by the gate: %v", err)
	}
}

// TestAuthoredAuthoredTrustInstalls is acceptance (e): the canonical path - an
// authored mandate with authored trust - installs.
func TestAuthoredAuthoredTrustInstalls(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	if stdout, stderr, code := runCLI(t, "compile", "--mandate", writeMandateDoc(t, t.TempDir(), "mandate.json", v1Mandate(nil)), "--out", out); code != 0 {
		t.Fatalf("compile exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if _, err := LoadMCPWrapper(filepath.Join(out, "mcp.json")); err != nil {
		t.Fatalf("authored mandate does not install: %v", err)
	}
}

// TestDraftCannotSmuggleAuthoredTrust is acceptance (f): --draft relaxes only
// the presence of trust, never where it may come from. A non-authored draft
// claiming authored trust stays MD-E011.
func TestDraftCannotSmuggleAuthoredTrust(t *testing.T) {
	mandatePath := writeMandateDoc(t, t.TempDir(), "mandate.json", draftWith(MandateProvenanceGenerated,
		map[string]any{"trust_source": MandateTrustAuthored}))
	_, stderr, code := runCLI(t, "compile", "--mandate", mandatePath,
		"--out", filepath.Join(t.TempDir(), "out"), "--draft",
		"--trust-baseline", writeTrustBaseline(t, testTrustBaseline()))
	if code != 1 || !strings.Contains(stderr, "MD-E011") {
		t.Fatalf("compile --draft exit %d stderr=%s, want exit 1 with MD-E011", code, stderr)
	}
}

// TestTrustFreeDraftProvenanceSurvivesSigning is acceptance (g) for the draft
// path: a trust-free draft is signable (policy validity), the labels survive in
// the signed body, and the signed file still compiles only in draft mode.
// TestGeneratedDraftProvenanceSurvivesSigning covers the trusted draft.
func TestTrustFreeDraftProvenanceSurvivesSigning(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	draftPath := writeMandateDoc(t, t.TempDir(), "mandate.json", trustFreeV1Draft())
	signedPath := signMandateFile(t, draftPath, filepath.Join(dir, "signer.pem"))

	data, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatal(err)
	}
	mandate, env, err := readMandateFile(signedPath, data)
	if err != nil {
		t.Fatal(err)
	}
	if mandate.Provenance != MandateProvenanceGenerated || mandate.TrustSource != "" {
		t.Fatalf("re-read provenance/trust_source = %q/%q, want generated/empty",
			mandate.Provenance, mandate.TrustSource)
	}
	rootPEM, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyMandateEnvelope(env, []string{string(rootPEM)}); err != nil {
		t.Fatalf("signed trust-free draft does not verify: %v", err)
	}
	if _, stderr, code := runCLI(t, "compile", "--mandate", signedPath, "--out", filepath.Join(dir, "out-install")); code != 1 || !strings.Contains(stderr, "not installable") {
		t.Fatalf("signed trust-free draft compiled outside draft mode: exit %d stderr=%s", code, stderr)
	}
	if stdout, stderr, code := runCLI(t, "compile", "--mandate", signedPath, "--out", filepath.Join(dir, "out-draft"), "--draft"); code != 0 {
		t.Fatalf("signed trust-free draft in draft mode: exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
}
