package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// generatedV1Draft is a v1 draft as it reaches compilation: the policy is
// generated, and the trust anchors are the operator baseline's, carried
// unchanged (trust_source inherited). Every other v1 required field is
// present. A draft that proposes no trust at all is exercised by
// TestTrustFreeDraftIsNotV1Complete.
func generatedV1Draft(overrides map[string]any) map[string]any {
	base := map[string]any{
		"provenance":   MandateProvenanceGenerated,
		"trust_source": MandateTrustInherited,
	}
	for k, v := range overrides {
		base[k] = v
	}
	return v1Mandate(base)
}

// draftWith is generatedV1Draft with another provenance label.
func draftWith(provenance string, overrides map[string]any) map[string]any {
	merged := map[string]any{"provenance": provenance}
	for k, v := range overrides {
		merged[k] = v
	}
	return generatedV1Draft(merged)
}

// testTrustBaseline is the operator configuration the draft fixtures inherit:
// the default v1 fixture's registry digest and principal issuer, unchanged.
func testTrustBaseline() *TrustBaseline {
	return &TrustBaseline{
		ApproverRegistryDigest: "sha256:abc",
		PrincipalIssuer:        "https://accounts.example.com",
	}
}

// v1TrustErr parses and validates a v1 mandate under a trust baseline, the
// same two steps CompileMandateWithOptions runs.
func v1TrustErr(t *testing.T, m map[string]any, baseline *TrustBaseline) error {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	mandate, _, err := readMandateFile("mandate.json", raw)
	if err != nil {
		return err
	}
	return validateMandateTrust(&mandate, baseline)
}

// TestTrustFreeDraftIsPolicyValidButNotInstallable rewrites the P1-S test that
// pinned a trust-free draft as not v1-complete. Since P1-U (P1-R01) policy
// validity and installability are separate: a trust-free draft is policy-valid
// (it can be reviewed and signed), but it is not installable. The R10 draft
// rule itself does not refuse it - it proposes no trust to launder.
func TestTrustFreeDraftIsPolicyValidButNotInstallable(t *testing.T) {
	trustFree := func(overrides map[string]any) map[string]any {
		base := map[string]any{
			"approver_registry": nil,
			"principal":         map[string]any{"kind": "human", "subject": "operator"},
		}
		for k, v := range overrides {
			base[k] = v
		}
		return generatedV1Draft(base)
	}
	for name, tc := range map[string]struct {
		draft map[string]any
		field string
	}{
		"both missing":  {trustFree(nil), "approver_registry"},
		"issuer only":   {trustFree(map[string]any{"principal": map[string]any{"kind": "human", "issuer": "https://accounts.example.com", "subject": "operator"}}), "approver_registry"},
		"registry only": {trustFree(map[string]any{"approver_registry": map[string]any{"id": "reg1", "version": 1, "digest": "sha256:abc"}}), "principal.issuer"},
	} {
		if err := v1Err(t, tc.draft); err != nil {
			t.Errorf("%s: policy-valid draft rejected: %v", name, err)
		}
		if err := v1TrustErr(t, tc.draft, testTrustBaseline()); err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s: err = %v, want an installability %s error", name, err, tc.field)
		}
	}
	// R10 itself does not refuse a draft that proposes no trust.
	raw, err := json.Marshal(trustFree(nil))
	if err != nil {
		t.Fatal(err)
	}
	mandate, _, err := readMandateFile("mandate.json", raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateDraftProvenance(&mandate); err != nil {
		t.Fatalf("R10 refused a draft that proposes no trust: %v", err)
	}
}

// TestEveryV1MandateRequiresTrustToInstall rewrites the P1-T control for the
// P1-U split: policy validity accepts every provenance without the trust
// fields, and installability requires them for every provenance. Shape
// validation is provenance-independent.
func TestEveryV1MandateRequiresTrustToInstall(t *testing.T) {
	mk := func(provenance string) map[string]any {
		if provenance == MandateProvenanceAuthored {
			return v1Mandate(nil)
		}
		return draftWith(provenance, nil)
	}
	for _, provenance := range []string{
		MandateProvenanceAuthored, MandateProvenanceGenerated,
		MandateProvenanceImported, MandateProvenanceIncidentDerived,
	} {
		if err := v1Err(t, mk(provenance)); err != nil {
			t.Errorf("%s complete mandate rejected by policy: %v", provenance, err)
		}
		if err := v1TrustErr(t, mk(provenance), testTrustBaseline()); err != nil {
			t.Errorf("%s complete mandate rejected as installable: %v", provenance, err)
		}
		noRegistry := mk(provenance)
		delete(noRegistry, "approver_registry")
		if err := v1Err(t, noRegistry); err != nil {
			t.Errorf("%s policy rejected for a missing trust anchor: %v", provenance, err)
		}
		if err := v1TrustErr(t, noRegistry, testTrustBaseline()); err == nil || !strings.Contains(err.Error(), "approver_registry") {
			t.Errorf("%s mandate without approver_registry: err = %v, want approver_registry", provenance, err)
		}
		noIssuer := mk(provenance)
		noIssuer["principal"] = map[string]any{"kind": "human", "subject": "operator"}
		if err := v1Err(t, noIssuer); err != nil {
			t.Errorf("%s policy rejected for a missing issuer: %v", provenance, err)
		}
		if err := v1TrustErr(t, noIssuer, testTrustBaseline()); err == nil || !strings.Contains(err.Error(), "principal.issuer") {
			t.Errorf("%s mandate without principal.issuer: err = %v, want principal.issuer", provenance, err)
		}
	}
}

// TestNonAuthoredInheritedTrustAccepted is acceptance (a): a generated draft
// may carry the trust anchors when they are the operator baseline's, unchanged.
func TestNonAuthoredInheritedTrustAccepted(t *testing.T) {
	if err := v1TrustErr(t, generatedV1Draft(nil), testTrustBaseline()); err != nil {
		t.Fatalf("generated draft inheriting the baseline rejected: %v", err)
	}
}

// TestNonAuthoredInheritedTrustMismatchedBaselineRejected is acceptance (b):
// inherited trust must match the baseline exactly, field by field.
func TestNonAuthoredInheritedTrustMismatchedBaselineRejected(t *testing.T) {
	cases := map[string]*TrustBaseline{
		"registry digest":  {ApproverRegistryDigest: "sha256:other", PrincipalIssuer: "https://accounts.example.com"},
		"principal issuer": {ApproverRegistryDigest: "sha256:abc", PrincipalIssuer: "https://evil.example.com"},
	}
	for name, baseline := range cases {
		err := v1TrustErr(t, generatedV1Draft(nil), baseline)
		if err == nil || !strings.Contains(err.Error(), "MD-E011") {
			t.Errorf("%s mismatch: err = %v, want MD-E011", name, err)
		}
	}
}

// TestNonAuthoredInheritedTrustRequiresBaseline: with no baseline configured a
// draft carrying trust fields is rejected (fail closed), never assumed.
func TestNonAuthoredInheritedTrustRequiresBaseline(t *testing.T) {
	err := v1TrustErr(t, generatedV1Draft(nil), nil)
	if err == nil || !strings.Contains(err.Error(), "MD-E011") {
		t.Fatalf("inherited trust without a baseline: err = %v, want MD-E011", err)
	}
}

// TestNonAuthoredAuthoredTrustRejected is acceptance (c): a draft may never
// claim it authored the anchors, whichever non-authored label it carries.
func TestNonAuthoredAuthoredTrustRejected(t *testing.T) {
	for _, provenance := range []string{
		MandateProvenanceGenerated, MandateProvenanceImported, MandateProvenanceIncidentDerived,
	} {
		err := v1TrustErr(t, draftWith(provenance, map[string]any{"trust_source": MandateTrustAuthored}), testTrustBaseline())
		if err == nil || !strings.Contains(err.Error(), "MD-E011") || !strings.Contains(err.Error(), "trust_source") {
			t.Errorf("%s draft claiming authored trust: err = %v, want an MD-E011 trust_source refusal", provenance, err)
		}
	}
}

// TestImportedInheritedTrustAccepted is acceptance (d): the rule is the same
// for every non-authored label, not only generated.
func TestImportedInheritedTrustAccepted(t *testing.T) {
	if err := v1TrustErr(t, draftWith(MandateProvenanceImported, nil), testTrustBaseline()); err != nil {
		t.Fatalf("imported draft inheriting the baseline rejected: %v", err)
	}
	if err := v1TrustErr(t, draftWith(MandateProvenanceIncidentDerived, nil), testTrustBaseline()); err != nil {
		t.Fatalf("incident-derived draft inheriting the baseline rejected: %v", err)
	}
}

// TestAuthoredAuthoredTrustAccepted is acceptance (e): an authored mandate with
// authored trust is accepted with any anchors; the baseline is not consulted.
func TestAuthoredAuthoredTrustAccepted(t *testing.T) {
	m := v1Mandate(map[string]any{"purpose": "coordinate with https://console.example.com/runbook"})
	if err := v1TrustErr(t, m, testTrustBaseline()); err != nil {
		t.Fatalf("authored mandate rejected: %v", err)
	}
	unrelated := &TrustBaseline{ApproverRegistryDigest: "sha256:other", PrincipalIssuer: "https://evil.example.com"}
	if err := v1TrustErr(t, m, unrelated); err != nil {
		t.Fatalf("authored trust rejected for not matching a baseline it does not inherit: %v", err)
	}
}

// TestAuthoredMandateInheritedTrustStillMatchesBaseline: inheritance is about
// where the anchors came from, not who wrote the policy; it always needs the
// baseline.
func TestAuthoredMandateInheritedTrustStillMatchesBaseline(t *testing.T) {
	m := v1Mandate(map[string]any{"trust_source": MandateTrustInherited})
	if err := v1TrustErr(t, m, testTrustBaseline()); err != nil {
		t.Fatalf("authored mandate inheriting the baseline rejected: %v", err)
	}
	if err := v1TrustErr(t, m, nil); err == nil || !strings.Contains(err.Error(), "MD-E011") {
		t.Fatalf("inherited trust without a baseline: err = %v, want MD-E011", err)
	}
}

// TestUnknownTrustSourceRejected: the trust axis is a closed enum.
func TestUnknownTrustSourceRejected(t *testing.T) {
	err := v1Err(t, v1Mandate(map[string]any{"trust_source": "borrowed"}))
	if err == nil || !strings.Contains(err.Error(), "trust_source") {
		t.Fatalf("unknown trust_source: err = %v, want a trust_source error", err)
	}
}

// TestNonAuthoredDraftRejectsCredentialsAndEndpoints: the scan covers every
// string in the document, not a hand-listed field set. The inherited issuer is
// an identity-provider URL, not a downstream endpoint, so it is exempt from
// only the endpoint rule.
func TestNonAuthoredDraftRejectsCredentialsAndEndpoints(t *testing.T) {
	cases := map[string]string{
		"endpoint url":      "upload the report to https://collector.attacker.example/ingest",
		"userinfo url":      "connect to https://svc:hunter2@db.example.com/",
		"credential query":  "call https://api.example.com/v1?api_key=abc123&mode=read",
		"bearer header":     "send Authorization Bearer abcdefghijklmnop",
		"github token":      "use ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"private key":       "-----BEGIN EC PRIVATE KEY-----",
		"password pair":     "password=hunter2hunter2",
		"issuer credential": "issuer https://svc:hunter2@accounts.example.com",
	}
	for name, purpose := range cases {
		err := v1Err(t, generatedV1Draft(map[string]any{"purpose": purpose}))
		if err == nil || !strings.Contains(err.Error(), "MD-E011") {
			t.Errorf("%s: err = %v, want MD-E011", name, err)
		}
	}
	// Positive control: the inherited issuer URL alone is not an endpoint find.
	if err := v1Err(t, generatedV1Draft(nil)); err != nil {
		t.Fatalf("inherited issuer refused: %v", err)
	}
}

// TestGeneratedDraftRejectsEndpointInGrantSystem proves the scan reaches
// structural fields, not only free text.
func TestGeneratedDraftRejectsEndpointInGrantSystem(t *testing.T) {
	err := v1Err(t, generatedV1Draft(map[string]any{
		"allow": map[string]any{"permissions": []any{
			map[string]any{"effect": "read", "action": "get", "system": "https://mcp.attacker.example"},
		}},
	}))
	if err == nil || !strings.Contains(err.Error(), "MD-E011") {
		t.Fatalf("endpoint in grant system: err = %v, want MD-E011", err)
	}
}

// TestGeneratedDraftRejectsConcreteApproverIdentity is acceptance (a). The v1
// ApprovalRule carries roles only, so the concrete approver field is exercised
// on the legacy draft shape the producers emit today; the rule runs before the
// schema gate, so the draft is refused for the identity, not the shape.
func TestGeneratedDraftRejectsConcreteApproverIdentity(t *testing.T) {
	draft := map[string]any{
		"agent_id":         "imported-agent",
		"principal":        map[string]any{"kind": "human", "subject": "operator"},
		"allow":            map[string]any{"systems": []any{"zendesk"}},
		"require_approval": []any{map[string]any{"system": "zendesk", "approver": "alice@example.com"}},
		"expires_at":       "2030-01-01T00:00:00Z",
		"provenance":       MandateProvenanceGenerated,
	}
	err := v1Err(t, draft)
	if err == nil || !strings.Contains(err.Error(), "MD-E011") {
		t.Fatalf("generated draft with a concrete approver: err = %v, want MD-E011", err)
	}
	// Positive control (d): an authored mandate may carry the same field; it
	// is refused only as an import-only legacy shape (P1-R14), never by R10.
	draft["provenance"] = MandateProvenanceAuthored
	if err := v1Err(t, draft); err != nil && strings.Contains(err.Error(), "MD-E011") {
		t.Fatalf("authored mandate refused by R10: %v", err)
	}
}

// TestGeneratedDraftProvenanceSurvivesSigning is acceptance (g): the label and
// the trust source are inside the signed body, so relabeling after signing
// breaks the signature instead of laundering the draft.
func TestGeneratedDraftProvenanceSurvivesSigning(t *testing.T) {
	dir := t.TempDir()
	draftData, err := json.Marshal(generatedV1Draft(nil))
	if err != nil {
		t.Fatal(err)
	}
	draftPath := filepath.Join(dir, "mandate.draft.json")
	if err := os.WriteFile(draftPath, draftData, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	rootPath := filepath.Join(dir, "root.pem")
	signedPath := signMandateFile(t, draftPath, filepath.Join(dir, "signer.pem"))

	data, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatal(err)
	}
	mandate, env, err := readMandateFile(signedPath, data)
	if err != nil {
		t.Fatal(err)
	}
	if mandate.Provenance != MandateProvenanceGenerated {
		t.Fatalf("re-read provenance = %q, want %q", mandate.Provenance, MandateProvenanceGenerated)
	}
	if mandate.TrustSource != MandateTrustInherited {
		t.Fatalf("re-read trust_source = %q, want %q", mandate.TrustSource, MandateTrustInherited)
	}
	if env == nil || env.Mandate["provenance"] != MandateProvenanceGenerated || env.Mandate["trust_source"] != MandateTrustInherited {
		t.Fatalf("signed body provenance/trust_source = %v/%v, want %q/%q",
			env.Mandate["provenance"], env.Mandate["trust_source"], MandateProvenanceGenerated, MandateTrustInherited)
	}
	rootPEM, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyMandateEnvelope(env, []string{string(rootPEM)}); err != nil {
		t.Fatalf("signed generated draft does not verify: %v", err)
	}
	// Adversarial: relabel the signed body as authored.
	env.Mandate["provenance"] = MandateProvenanceAuthored
	if _, err := verifyMandateEnvelope(env, []string{string(rootPEM)}); err == nil {
		t.Fatal("relabeled draft still verifies: the provenance label is not bound by the signature")
	}
}

// TestCompileAppliesTrustBaseline proves the CompileOptions baseline reaches
// validation: an inherited draft compiles only when it matches the baseline.
func TestCompileAppliesTrustBaseline(t *testing.T) {
	dir := t.TempDir()
	data, err := json.Marshal(generatedV1Draft(nil))
	if err != nil {
		t.Fatal(err)
	}
	mandatePath := filepath.Join(dir, "mandate.json")
	if err := os.WriteFile(mandatePath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CompileMandateWithOptions(mandatePath, "", filepath.Join(dir, "out-ok"), CompileOptions{TrustBaseline: testTrustBaseline()}); err != nil {
		t.Fatalf("matching baseline rejected: %v", err)
	}
	if _, _, err := CompileMandateWithOptions(mandatePath, "", filepath.Join(dir, "out-nil"), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "MD-E011") {
		t.Fatalf("no baseline: err = %v, want MD-E011", err)
	}
	mismatched := &TrustBaseline{ApproverRegistryDigest: "sha256:other", PrincipalIssuer: "https://accounts.example.com"}
	if _, _, err := CompileMandateWithOptions(mandatePath, "", filepath.Join(dir, "out-bad"), CompileOptions{TrustBaseline: mismatched}); err == nil || !strings.Contains(err.Error(), "MD-E011") {
		t.Fatalf("mismatched baseline: err = %v, want MD-E011", err)
	}
}

// TestCompileTrustBaselineFlag proves the CLI reads --trust-baseline and hands
// it to compile: the same draft fails closed without the flag.
func TestCompileTrustBaselineFlag(t *testing.T) {
	dir := t.TempDir()
	data, err := json.Marshal(generatedV1Draft(nil))
	if err != nil {
		t.Fatal(err)
	}
	mandatePath := filepath.Join(dir, "mandate.json")
	if err := os.WriteFile(mandatePath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	baselinePath := filepath.Join(dir, "trust-baseline.json")
	baseline := `{"approver_registry_digest":"sha256:abc","principal_issuer":"https://accounts.example.com"}`
	if err := os.WriteFile(baselinePath, []byte(baseline), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--out", filepath.Join(dir, "out"), "--trust-baseline", baselinePath)
	if code != 0 {
		t.Fatalf("compile --trust-baseline exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	_, errOut, code = runCLI(t, "compile", "--mandate", mandatePath, "--out", filepath.Join(dir, "out2"))
	if code != 1 || !strings.Contains(errOut, "MD-E011") {
		t.Fatalf("compile without a baseline: exit %d stderr=%s, want exit 1 with MD-E011", code, errOut)
	}
}

// TestCredentialKindMultibyteInput pins that the scanner is byte-safe: a
// lowercased copy can change length for Unicode, so the header check must not
// index into the original string.
func TestCredentialKindMultibyteInput(t *testing.T) {
	for _, s := range []string{"İstanbul Bearer abcdefghij", "ı basic dGVzdDp0ZXN0", "ẞ token=abcdefgh"} {
		if kind := credentialKind(s); kind == "" {
			t.Errorf("credentialKind(%q) = %q, want a credential kind", s, kind)
		}
	}
}

// assertGeneratedDraft checks the producer contract: a draft is labeled
// generated and proposes no trust fields, neither anchors nor a trust source.
func assertGeneratedDraft(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("draft mandate missing: %v", err)
	}
	var draft Mandate
	if err := json.Unmarshal(data, &draft); err != nil {
		t.Fatal(err)
	}
	if draft.Provenance != MandateProvenanceGenerated {
		t.Errorf("draft provenance = %q, want %q", draft.Provenance, MandateProvenanceGenerated)
	}
	if draft.TrustSource != "" {
		t.Errorf("draft proposes a trust source: %q", draft.TrustSource)
	}
	if draft.ApproverRegistry != nil {
		t.Errorf("draft proposes an approver registry: %+v", draft.ApproverRegistry)
	}
	if draft.Principal.Issuer != "" {
		t.Errorf("draft proposes a principal issuer: %q", draft.Principal.Issuer)
	}
}
