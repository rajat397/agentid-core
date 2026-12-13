package agentid

import (
	"errors"
	"fmt"
)

// PQ-leg helpers (design §4.1/D3): a receipt whose post-quantum
// ML-DSA-65 signature is still pending carries outcome status
// "pending_pq" and must verify as valid_primary_pq_pending, never as
// plain valid. Signatures are excluded from the receipt body digest, so
// the late PQ signature appends without changing the receipt id.

// PQLegPresent reports whether the receipt carries an ML-DSA-65
// signature (primary or additional).
func PQLegPresent(receipt Receipt) bool {
	if receipt.Signature != nil && receipt.Signature.Alg == AlgMLDSA65 {
		return true
	}
	for _, signature := range receipt.Signatures {
		if signature.Alg == AlgMLDSA65 {
			return true
		}
	}
	return false
}

// PQLegPending reports whether the receipt declares a pending PQ leg
// (outcome status "pending_pq") that has not landed yet. Once the PQ
// signature is attached the same marker counts as complete: the outcome
// cannot be rewritten without changing the body digest.
func PQLegPending(receipt Receipt) bool {
	return stringField(receipt.Outcome, "status") == "pending_pq" && !PQLegPresent(receipt)
}

// PQLegSummary counts receipts with a complete PQ leg and with a
// declared-but-pending one (bundle verify reporting both legs
// distinctly). Receipts that never declared a PQ leg count in neither.
func PQLegSummary(receipts []Receipt) (complete, pending int) {
	for _, receipt := range receipts {
		switch {
		case PQLegPresent(receipt):
			complete++
		case PQLegPending(receipt):
			pending++
		}
	}
	return complete, pending
}

// AttachPQLeg signs the receipt body with signer and appends the
// signature as the late PQ leg. The receipt id and body digest are
// unchanged by construction (signatures are excluded from Body); this
// function verifies that anyway and refuses anything else: nil or
// non-PQ signer, duplicate leg, or a receipt whose id does not match its
// body digest.
func AttachPQLeg(receipt *Receipt, signer Signer) error {
	if receipt == nil {
		return errors.New("attach pq leg: nil receipt")
	}
	if signer == nil {
		return errors.New("attach pq leg: nil signer")
	}
	if PQLegPresent(*receipt) {
		return errors.New("attach pq leg: receipt already carries an ML-DSA-65 signature")
	}
	hashBefore, err := receipt.Hash()
	if err != nil {
		return err
	}
	if receipt.ID == "" || receipt.ID != "rcp_"+hashBefore {
		return errors.New("attach pq leg: receipt id does not match its body digest")
	}
	signature, err := signer.Sign(receipt.Body())
	if err != nil {
		return err
	}
	if signature.Alg != AlgMLDSA65 {
		return fmt.Errorf("attach pq leg: signer algorithm %q is not %s", signature.Alg, AlgMLDSA65)
	}
	receipt.Signatures = append(receipt.Signatures, signature)
	hashAfter, err := receipt.Hash()
	if err != nil {
		return err
	}
	if hashAfter != hashBefore {
		return errors.New("attach pq leg: body digest changed (signatures must be excluded from Body)")
	}
	return nil
}
