package agentid

import (
	"strings"
	"testing"
)

// S2-04 remaining: id integrity + signature_alg consistency in offline verify.

func buildSignedSingle(t *testing.T) (*Ledger, *Receipt, *DevSigner) {
	t.Helper()
	signer, pub := newSigner(t, "s2_04_remaining_key")
	subject := map[string]any{"type": "human", "id": "usr"}
	delegation, err := CreateDelegation(nil, subject, "agent", testConstraints(),
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	ledger := &Ledger{}
	receipt, result, err := Act(ledger, []Delegation{delegation}, testAction(),
		ExampleProfile(), pub, ActOptions{Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != "valid" {
		t.Fatalf("outcome: %s (%s)", result.Outcome, result.Reason)
	}
	// drop PQ extra signatures for a clean single-signed baseline
	receipt.Signatures = nil
	if problems := ledger.VerifyChain(ledger.SignerKeys); len(problems) > 0 {
		t.Fatalf("baseline chain failed verification: %v", problems)
	}
	return ledger, receipt, signer
}

func TestVerifyChainRejectsTamperedID(t *testing.T) {
	ledger, receipt, _ := buildSignedSingle(t)
	receipt.ID = "rcp_deadbeef" // truncated / wrong id; body unchanged
	problems := ledger.VerifyChain(ledger.SignerKeys)
	if len(problems) == 0 || !containsSubstr(problems, "id") {
		t.Fatalf("tampered id accepted by VerifyChain: %v", problems)
	}
	if problems := ledger.VerifyHashes(); len(problems) == 0 {
		t.Fatalf("tampered id accepted by VerifyHashes: %v", problems)
	}
}

func TestVerifyChainRejectsSignatureAlgMismatch(t *testing.T) {
	ledger, receipt, _ := buildSignedSingle(t)
	// unsigned `signature.alg` disagrees with signed `signature_alg`
	receipt.Signature.Alg = "not-the-signed-alg"
	problems := ledger.VerifyChain(ledger.SignerKeys)
	if len(problems) == 0 || !containsSubstr(problems, "signature_alg") {
		t.Fatalf("signature_alg mismatch accepted by VerifyChain: %v", problems)
	}
}

// Clean isolation: signature itself VERIFIES, but signed `signature_alg`
// disagrees with unsigned `signature.alg`. Only an explicit check catches it.
func TestVerifyChainRejectsSignatureAlgMismatchEvenWhenSignatureValid(t *testing.T) {
	ledger, receipt, signer := buildSignedSingle(t)
	receipt.SignatureAlg = "ES256-claimed-other" // signed field
	if h, err := receipt.Hash(); err != nil {
		t.Fatal(err)
	} else {
		receipt.ID = "rcp_" + h
	}
	sig, err := signer.Sign(receipt.Body())
	if err != nil {
		t.Fatal(err)
	}
	receipt.Signature = &sig // signature.alg stays ES256; signature verifies
	if sig.Alg == receipt.SignatureAlg {
		t.Fatal("test setup invalid: algs not mismatched")
	}
	problems := ledger.VerifyChain(ledger.SignerKeys)
	if len(problems) == 0 || !containsSubstr(problems, "signature_alg") {
		t.Fatalf("signature_alg mismatch accepted despite valid signature: %v", problems)
	}
}

func TestVerifyChainRejectsEmptySignatureAlg(t *testing.T) {
	ledger, receipt, signer := buildSignedSingle(t)
	receipt.SignatureAlg = "" // signed empty
	if h, err := receipt.Hash(); err != nil {
		t.Fatal(err)
	} else {
		receipt.ID = "rcp_" + h
	}
	sig, err := signer.Sign(receipt.Body())
	if err != nil {
		t.Fatal(err)
	}
	receipt.Signature = &sig
	problems := ledger.VerifyChain(ledger.SignerKeys)
	if len(problems) == 0 {
		t.Fatalf("empty signature_alg accepted by VerifyChain: %v", problems)
	}
}

func containsSubstr(items []string, sub string) bool {
	for _, s := range items {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
