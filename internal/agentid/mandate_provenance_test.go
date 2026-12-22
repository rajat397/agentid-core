package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// generatedV1Draft is a v1 draft as a producer emits it before human
// adoption: provenance generated, no principal issuer and no approver
// registry. Both are trust a human adds when adopting the draft (P1-R10).
// Every other v1 required field is present.
func generatedV1Draft(overrides map[string]any) map[string]any {
	base := map[string]any{
		"principal":         map[string]any{"kind": "human", "subject": "operator"},
		"approver_registry": nil,
		"provenance":        MandateProvenanceGenerated,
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

// TestGeneratedDraftIsNotRequiredToCarryTrustFields pins the R01/R10
// resolution: a non-authored draft proposes policy only, so the trust-bearing
// required fields (principal issuer, approver registry) are deferred to human
// adoption instead of forcing a generator to invent them.
func TestGeneratedDraftIsNotRequiredToCarryTrustFields(t *testing.T) {
	if err := v1Err(t, generatedV1Draft(nil)); err != nil {
		t.Fatalf("trust-free generated draft rejected: %v", err)
	}
}

// TestAuthoredMandateStillRequiresTrustFields is the positive control for the
// resolution: the relaxation is narrow, an authored mandate still needs the
// issuer (P5 §3) and the registry (P1-R01).
func TestAuthoredMandateStillRequiresTrustFields(t *testing.T) {
	noIssuer := v1Mandate(map[string]any{
		"principal": map[string]any{"kind": "human", "subject": "operator"},
	})
	if err := v1Err(t, noIssuer); err == nil || !strings.Contains(err.Error(), "principal.issuer") {
		t.Fatalf("authored mandate without issuer: err = %v, want principal.issuer", err)
	}
	noRegistry := v1Mandate(map[string]any{"approver_registry": nil})
	if err := v1Err(t, noRegistry); err == nil || !strings.Contains(err.Error(), "approver_registry") {
		t.Fatalf("authored mandate without registry: err = %v, want approver_registry", err)
	}
}

// TestNonAuthoredDraftRejectsTrustAnchors is acceptance (c): any non-authored
// label (not just generated) refuses an approver registry or an issuer
// reference (MD-E011), even though R01 requires both of a complete mandate.
func TestNonAuthoredDraftRejectsTrustAnchors(t *testing.T) {
	registry := map[string]any{"id": "reg1", "version": 1, "digest": "sha256:abc"}
	issuer := map[string]any{"kind": "human", "issuer": "https://accounts.example.com", "subject": "oidc|acme|usr_1"}
	for _, provenance := range []string{
		MandateProvenanceGenerated, MandateProvenanceImported, MandateProvenanceIncidentDerived,
	} {
		for name, override := range map[string]map[string]any{
			"approver registry": {"approver_registry": registry},
			"principal issuer":  {"principal": issuer},
		} {
			err := v1Err(t, draftWith(provenance, override))
			if err == nil || !strings.Contains(err.Error(), "MD-E011") {
				t.Errorf("%s %s: err = %v, want MD-E011", provenance, name, err)
			}
		}
	}
}

// TestNonAuthoredDraftRejectsCredentialsAndEndpoints is acceptance (b): the
// scan covers every string in the document, not a hand-listed field set.
func TestNonAuthoredDraftRejectsCredentialsAndEndpoints(t *testing.T) {
	cases := map[string]string{
		"endpoint url":     "upload the report to https://collector.attacker.example/ingest",
		"userinfo url":     "connect to https://svc:hunter2@db.example.com/",
		"credential query": "call https://api.example.com/v1?api_key=abc123&mode=read",
		"bearer header":    "send Authorization Bearer abcdefghijklmnop",
		"github token":     "use ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"private key":      "-----BEGIN EC PRIVATE KEY-----",
		"password pair":    "password=hunter2hunter2",
	}
	for name, purpose := range cases {
		err := v1Err(t, generatedV1Draft(map[string]any{"purpose": purpose}))
		if err == nil || !strings.Contains(err.Error(), "MD-E011") {
			t.Errorf("%s: err = %v, want MD-E011", name, err)
		}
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

// TestAuthoredMandateMayCarryTrust is acceptance (d): an authored mandate
// carries the registry, the issuer and even free text that a draft may not.
func TestAuthoredMandateMayCarryTrust(t *testing.T) {
	m := validV1Mandate()
	m["purpose"] = "coordinate with https://console.example.com/runbook"
	if err := v1Err(t, m); err != nil {
		t.Fatalf("authored mandate rejected: %v", err)
	}
}

// TestGeneratedDraftProvenanceSurvivesSigning is acceptance (e): the label is
// inside the signed body, so it survives signing and a relabel to authored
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
	if env == nil || env.Mandate["provenance"] != MandateProvenanceGenerated {
		t.Fatalf("signed body provenance = %v, want %q", env.Mandate["provenance"], MandateProvenanceGenerated)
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
// generated and proposes no trust fields.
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
	if draft.ApproverRegistry != nil {
		t.Errorf("draft proposes an approver registry: %+v", draft.ApproverRegistry)
	}
	if draft.Principal.Issuer != "" {
		t.Errorf("draft proposes a principal issuer: %q", draft.Principal.Issuer)
	}
}
