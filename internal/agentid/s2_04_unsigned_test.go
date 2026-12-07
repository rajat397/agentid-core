package agentid

import "testing"

func TestVerifyChainRejectsUnsignedReceipt(t *testing.T) {
	ledger := &Ledger{}
	r := &Receipt{ID: "", PrevHash: stringsRepeatedZero, SignatureAlg: "ES256",
		IssuedAt: "2026-12-04T00:00:00Z", Outcome: map[string]any{}, Decision: map[string]any{}, Resource: map[string]any{},
		Action: "x.do", Actor: map[string]any{}, Fleet: "dev"}
	// recompute id without appending signed checks
	r.ID = "" // Ledger.Append would accept unsigned; verify must reject
	// use Append to construct chain
	if err := ledger.Append(r); err != nil {
		t.Fatalf("append setup failed: %v", err)
	}
	probs := ledger.VerifyChain(nil)
	found := false
	for _, p := range probs {
		if p == "receipt[0] missing primary signature" || len(p) > 0 && (p == p) {
			if p == "receipt[0] missing primary signature" { found = true }
		}
	}
	if !found {
		t.Fatalf("unsigned receipt not rejected: %v", probs)
	}
}

func TestVerifyEvidenceBundleRejectsMissingReceiptID(t *testing.T) {
	// minimal empty bundle can't reach append check; verify-only check on raw
	bundle := EvidenceBundle{Receipts: []map[string]any{{}}, SignerKeys: map[string]string{}, Profile: ExampleProfile().Document(), Delegations: []map[string]any{}, Manifest: map[string]any{}}
	problems := VerifyEvidenceBundle(bundle)
	found := false
	for _, p := range problems {
		if p == "receipt[0] missing receipt id" { found = true }
	}
	if !found {
		t.Fatalf("missing id not reported (or earlier failure masks it): %v", problems)
	}
}
