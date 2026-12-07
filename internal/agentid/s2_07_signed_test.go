package agentid

import (
	"math/big"
	"testing"
	"time"
)

func TestS2_07_RequireSignedApprovalsLegacyRejected(t *testing.T) {
	d, _ := bareSideEffectDelegation(t)
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	digest, _ := EnvelopeDigest(action)
	now, _ := time.Parse(timeLayout, "2026-12-04T00:00:00Z")
	zero := new(big.Rat).SetInt64(0)

	// no signature -> invalid when requireSigned
	noSig := map[string]any{"id": "a", "delegation_id": d.ID, "action": "x.do", "approver": "h", "nonce": "n", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": digest}
	if ok, _ := checkApproval(noSig, d, action, Atom{Path: "/attributes/amount"}, zero, now, true); ok {
		t.Fatal("no signature accepted under RequireSignedApprovals")
	}
	// consequential S2-01 cannot be satisfied by legacy amount; checkConsequential rejects no envelope_digest.
	legacy := map[string]any{"id": "a", "delegation_id": d.ID, "action": "x.do", "approver": "h", "nonce": "n", "expires_at": "2030-01-01T00:00:00Z", "amount": "1.00"}
	if ok, _ := checkConsequentialApproval(legacy, d, action, now, false); ok {
		t.Fatal("legacy amount without digest accepted for consequential")
	}
}
