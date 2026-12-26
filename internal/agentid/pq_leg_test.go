package agentid

import (
	"strings"
	"testing"
)

// mintTestReceipt builds a minimal receipt whose body (including the
// outcome status) is fixed before signing: id = body digest, primary
// ES256 signature over that body. pending declares a pending PQ leg.
func mintTestReceipt(t *testing.T, signer Signer, pending bool) Receipt {
	t.Helper()
	status := "allowed_pending"
	if pending {
		status = "pending_pq"
	}
	receipt := Receipt{
		IssuedAt:     "2026-12-13T00:00:00Z",
		Fleet:        "default",
		Actor:        map[string]any{"type": "agent", "id": "agent-1"},
		DelegationID: "dlg_1",
		Action:       "ad.credit.purchase",
		Resource:     map[string]any{"system": "meta-ads"},
		Decision: map[string]any{
			"result":          "allowed",
			"profile_digest":  strings.Repeat("a", 43),
			"envelope_digest": strings.Repeat("b", 64),
		},
		Outcome:    map[string]any{"status": status},
		ActionType: "observed",
		PrevHash:   stringsRepeatedZero,
		// signed body field: must be fixed before hashing and signing.
		SignatureAlg: "ES256",
	}
	signature, err := signer.Sign(receipt.Body())
	if err != nil {
		t.Fatal(err)
	}
	if signature.Alg != receipt.SignatureAlg {
		t.Fatalf("test signer alg %q != %q", signature.Alg, receipt.SignatureAlg)
	}
	receipt.Signature = &signature
	hash, err := receipt.Hash()
	if err != nil {
		t.Fatal(err)
	}
	receipt.ID = "rcp_" + hash
	return receipt
}

func testKeys(signers ...Signer) map[string]string {
	keys := map[string]string{}
	for _, signer := range signers {
		for kid, material := range signer.PublicKeys() {
			keys[kid] = material
		}
	}
	return keys
}

func TestPQLegPredicates(t *testing.T) {
	signer := durableReviewer(t)
	receipt := mintTestReceipt(t, signer, true)
	if PQLegPresent(receipt) {
		t.Fatal("receipt without PQ signature reports a PQ leg")
	}
	if !PQLegPending(receipt) {
		t.Fatal("pending marker without PQ leg not reported pending")
	}
	receipt.Outcome = map[string]any{"status": "allowed_pending"}
	if PQLegPending(receipt) {
		t.Fatal("receipt without pending marker reported pending")
	}
	complete := mintTestReceipt(t, signer, true)
	complete.Signatures = []Signature{{Alg: AlgMLDSA65, Kid: "pq", Value: "x"}}
	if !PQLegPresent(complete) || PQLegPending(complete) {
		t.Fatal("PQ leg present must be complete, never pending")
	}
}

func TestVerifyReceiptExternalPQPendingNeverPlainValid(t *testing.T) {
	signer := durableReviewer(t)
	keys := testKeys(signer)
	receipt := mintTestReceipt(t, signer, true)
	response := VerifyReceiptExternal(receipt, keys)
	if response.Verified {
		t.Fatalf("pending PQ leg verified as plain valid: %+v", response)
	}
	if response.Verdict != "valid_primary_pq_pending" {
		t.Fatalf("verdict = %q, want valid_primary_pq_pending", response.Verdict)
	}
	if !strings.Contains(response.Reason, "pq") {
		t.Fatalf("reason must name the pending PQ leg: %q", response.Reason)
	}
	// Without the pending marker the same receipt is plain valid.
	plainReceipt := mintTestReceipt(t, signer, false)
	plain := VerifyReceiptExternal(plainReceipt, keys)
	if !plain.Verified || plain.Verdict != "valid" {
		t.Fatalf("non-pending receipt verdict = %+v", plain)
	}
	// A broken primary signature stays invalid even with the marker.
	tampered := receipt
	tampered.Signature = &Signature{Alg: "ES256", Kid: "x", Value: "bad"}
	if got := VerifyReceiptExternal(tampered, keys); got.Verdict != "invalid" || got.Verified {
		t.Fatalf("tampered pending receipt verdict = %+v", got)
	}
}

func TestAttachPQLegKeepsReceiptID(t *testing.T) {
	signer := durableReviewer(t)
	receipt := mintTestReceipt(t, signer, true)
	before := receipt.ID
	hashBefore, err := receipt.Hash()
	if err != nil {
		t.Fatal(err)
	}
	pqSigner, err := NewPQSigner("pq-late")
	if err != nil {
		t.Fatal(err)
	}
	if err := AttachPQLeg(&receipt, pqSigner); err != nil {
		t.Fatal(err)
	}
	hashAfter, err := receipt.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ID != before || hashAfter != hashBefore {
		t.Fatalf("id/hash changed: id %q -> %q, hash %q -> %q", before, receipt.ID, hashBefore, hashAfter)
	}
	if !PQLegPresent(receipt) || PQLegPending(receipt) {
		t.Fatal("attached PQ leg not recognized as complete")
	}
	last := receipt.Signatures[len(receipt.Signatures)-1]
	if last.Alg != AlgMLDSA65 || last.Kid != "pq-late" {
		t.Fatalf("attached signature = %+v", last)
	}
	if got := VerifyReceiptExternal(receipt, testKeys(signer, pqSigner)); !got.Verified || got.Verdict != "valid" {
		t.Fatalf("late-attached receipt verdict = %+v", got)
	}
}

func TestAttachPQLegErrors(t *testing.T) {
	signer := durableReviewer(t)
	receipt := mintTestReceipt(t, signer, true)
	pqSigner, err := NewPQSigner("pq-late")
	if err != nil {
		t.Fatal(err)
	}
	if err := AttachPQLeg(&receipt, nil); err == nil {
		t.Fatal("nil signer accepted")
	}
	if err := AttachPQLeg(&receipt, signer); err == nil {
		t.Fatal("non-PQ signer accepted")
	}
	if err := AttachPQLeg(&receipt, pqSigner); err != nil {
		t.Fatal(err)
	}
	if err := AttachPQLeg(&receipt, pqSigner); err == nil {
		t.Fatal("duplicate PQ leg accepted")
	}
	bad := Receipt{ID: "rcp_wrong"}
	if err := AttachPQLeg(&bad, pqSigner); err == nil {
		t.Fatal("receipt with mismatched id accepted")
	}
}

func TestPQLegSummary(t *testing.T) {
	signer := durableReviewer(t)
	pendingReceipt := mintTestReceipt(t, signer, true)
	complete := pendingReceipt
	complete.Signatures = []Signature{{Alg: AlgMLDSA65, Kid: "pq", Value: "x"}}
	allowed := mintTestReceipt(t, signer, false)
	gotComplete, gotPending := PQLegSummary([]Receipt{pendingReceipt, complete, allowed})
	if gotComplete != 1 || gotPending != 1 {
		t.Fatalf("summary = %d complete, %d pending; want 1/1", gotComplete, gotPending)
	}
}

func TestEvidenceVerifyReportsPQBothLegs(t *testing.T) {
	dir := t.TempDir()
	bundlePath := dir + "/bundle.json"
	if _, _, code := runCLI(t, "evidence", "export", "--demo", "--out", bundlePath); code != 0 {
		t.Fatalf("export exit %d", code)
	}
	stdout, errOut, code := runCLI(t, "evidence", "verify", "--self-consistent", "--file", bundlePath)
	if code != 0 {
		t.Fatalf("verify exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "pq legs:") {
		t.Fatalf("verify must report both PQ legs distinctly:\n%s", stdout)
	}
}
