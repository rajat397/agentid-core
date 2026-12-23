package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// verify-signed reads crosstest artifacts, not evidence bundles. A bundle fed
// to it must fail with a redirect to `evidence verify`, never with a bare
// "signature invalid" that sends the operator hunting a nonexistent key bug.
func TestVerifySignedRejectsEvidenceBundleShape(t *testing.T) {
	outDir := t.TempDir()
	const credentialEnv = "AGENTID_VERIFY_SIGNED_TEST_TOKEN"
	t.Setenv(credentialEnv, "quickstart-secret")
	if _, err := RunQuickstart(outDir, credentialEnv); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(outDir, "quickstart-bundle.json")
	if _, err := VerifySignedArtifact(path); err == nil {
		t.Fatal("verify-signed accepted an evidence bundle")
	} else if !strings.Contains(err.Error(), "evidence verify") {
		t.Fatalf("bundle rejection does not redirect to evidence verify: %v", err)
	}
	_ = os.Remove(path)
}

// A future crosstest emitter might embed a "receipts" key in a genuine
// signed artifact. The bundle redirect must only fire for real bundles
// (receipts + manifest), never for signed artifacts that verify.
func TestVerifySignedAcceptsArtifactWithStrayReceiptsKey(t *testing.T) {
	privatePEM, publicPEM, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewDevSigner(privatePEM, publicPEM, "cross_key")
	if err != nil {
		t.Fatal(err)
	}
	delegation, err := CreateDelegation(nil,
		map[string]any{"type": "human", "id": "usr_1"}, "agent",
		map[string]any{"permissions": []any{map[string]any{
			"action": "support.ticket.resolve", "system": "zendesk"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	ledger := &Ledger{}
	receipt, _, err := Act(ledger, []Delegation{delegation}, map[string]any{
		"action": "support.ticket.resolve", "system": "zendesk",
		"resource_type": "ticket", "resource_id": "t1", "count": 1,
	}, ExampleProfile(), publicPEM, ActOptions{Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for kid, material := range signer.PublicKeys() {
		keys[kid] = material
	}
	artifact := map[string]any{
		"delegation_body":    delegation.UnsignedBody(),
		"delegation_sig_obj": delegation.Signature,
		"receipt_body":       receipt.Body(),
		"receipt_sig_obj":    receipt.Signature,
		"signer_keys":        keys,
		"receipts":           []any{},
	}
	data, err := json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cross.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySignedArtifact(path)
	if err != nil {
		t.Fatalf("genuine artifact with stray receipts key rejected: %v", err)
	}
	if len(verified) == 0 {
		t.Fatal("genuine artifact verified nothing")
	}
}
