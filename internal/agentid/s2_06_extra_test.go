package agentid

import "testing"

func TestS2_06_RogueKeyForTrustedNameRejected(t *testing.T) {
	d, _ := bareSideEffectDelegation(t)
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	digest, _ := EnvelopeDigest(action)
	approvalBase := map[string]any{"id": "a", "delegation_id": d.ID, "action": "x.do", "approver": "human",
		"nonce": "n", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": digest}
	// real trusted key
	humanSigner, _ := newSigner(t, "human_key")
	humanKid := humanSigner.Kid()
	humanPub, _ := humanSigner.PublicKey(humanKid)
	trusted := map[string]string{"human": humanPub}
	// rogue key for trusted name
	rogueSigner, _ := newSigner(t, "rogue_key")
	rogueApproval, _ := SignApproval(approvalBase, rogueSigner)
	if ok, _ := checkTrustedApprover(rogueApproval, d, trusted); ok { t.Fatal("rogue key for trusted name accepted") }
	// wrong key
	if ok, _ := checkTrustedApprover(rogueApproval, d, map[string]string{"human": humanPub}); ok { t.Fatal("wrong key accepted") }
	_ = approvalBase
}
