package agentid

import (
	"testing"
	"time"
)

func TestS2_06_TrustedApproverAndNoSelfSign(t *testing.T) {
	d, _ := bareSideEffectDelegation(t)
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	digest, _ := EnvelopeDigest(action)
	mk := func(approver string) map[string]any {
		return map[string]any{"id": "a", "delegation_id": d.ID, "action": "x.do", "approver": approver,
			"nonce": "n", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": digest}
	}
	now, _ := time.Parse(timeLayout, "2026-12-04T00:00:00Z")
	trusted := map[string]string{"human": "", "agent": ""}
	_ = now

	// no self-sign
	agentSigner, _ := newSigner(t, "agent_key")
	selfSigned, _ := SignApproval(mk("agent"), agentSigner)
	if ok, _ := checkTrustedApprover(selfSigned, d, trusted); ok {
		t.Fatal("self-sign accepted")
	}
	// trusted approver
	humanSigner, _ := newSigner(t, "human_key")
	humanKid := humanSigner.Kid()
	humanPub, _ := humanSigner.PublicKey(humanKid)
	trusted["human"] = humanPub
	humanSigned, _ := SignApproval(mk("human"), humanSigner)
	if ok, why := checkTrustedApprover(humanSigned, d, trusted); !ok {
		t.Fatalf("trusted approver rejected: %s", why)
	}
	// untrusted approver
	strangerSigner, _ := newSigner(t, "stranger_key")
	strangerSigned, _ := SignApproval(mk("stranger"), strangerSigner)
	if ok, _ := checkTrustedApprover(strangerSigned, d, trusted); ok {
		t.Fatal("untrusted approver accepted")
	}
}
