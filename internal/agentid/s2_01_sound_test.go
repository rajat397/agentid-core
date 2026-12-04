package agentid

import "testing"

// S2-01 sound slice: consequential (non-amount) side effect, no cosign_above.
func bareSideEffectDelegation(t *testing.T) (Delegation, []byte) {
	t.Helper()
	signer, pub := newSigner(t, "s2_key")
	d, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	return d, pub
}

func TestS2_01_SoundConsequentialApproval(t *testing.T) {
	d, pub := bareSideEffectDelegation(t)
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	strict := ExampleProfile()
	strict.RequireApprovalForSideEffect = true

	// no approval -> invalid (not indeterminate), no earlier cosign to mask it
	got := Validate([]Delegation{d}, action, strict, pub, ValidationOptions{})
	if got.Outcome != "invalid" {
		t.Fatalf("want invalid, got %+v", got)
	}

	// legacy amount-only approval (no envelope_digest) -> invalid
	legacy := map[string]any{"id": "a", "delegation_id": d.ID, "action": "x.do",
		"approver": "h", "nonce": "n", "expires_at": "2030-01-01T00:00:00Z", "amount": "1.00"}
	got = Validate([]Delegation{d}, action, strict, pub, ValidationOptions{Approval: legacy})
	if got.Outcome == "valid" {
		t.Fatalf("legacy amount-only approval accepted for consequential action: %+v", got)
	}

	// envelope_digest present but wrong -> invalid
	digest, _ := EnvelopeDigest(action)
	wrong := map[string]any{"id": "a", "delegation_id": d.ID, "action": "x.do",
		"approver": "h", "nonce": "n", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": "sha256:bad"}
	_ = digest
	got = Validate([]Delegation{d}, action, strict, pub, ValidationOptions{Approval: wrong})
	if got.Outcome == "valid" {
		t.Fatalf("wrong envelope_digest accepted: %+v", got)
	}

	// read stage unaffected
	read := map[string]any{"action": "x.do", "system": "sys", "stage": StageRead}
	got = Validate([]Delegation{d}, read, strict, pub, ValidationOptions{})
	if got.Outcome != "valid" {
		t.Fatalf("read stage broke: %+v", got)
	}
}

func TestS2_01_StrictBoolParsing(t *testing.T) {
	_, err := ProfileFromMap(map[string]any{
		"uri": "u", "iss": "i", "max_chain_length": 3, "max_token_lifetime": 900,
		"max_clock_skew": 30, "max_pop_window": 60, "max_status_age": 60,
		"predicates": []any{"eq"}, "status_values": map[string]any{},
		"signature_algs": []any{"ES256"}, "require_approval_for_side_effect": "yes",
	})
	if err == nil {
		t.Fatal("non-bool require_approval_for_side_effect should error, not silently false")
	}
}
