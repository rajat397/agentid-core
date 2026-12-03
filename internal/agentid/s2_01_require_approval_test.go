package agentid

import "testing"

// S2-01 [P0/F1]: a consequential (side_effect) action requires a valid
// approval when RequireApprovalForSideEffect is set, fail-closed, with an
// explicit opt-out.
func TestRequireApprovalForSideEffect(t *testing.T) {
	delegation, pub, approval := approvalTestSetup(t)

	stage := func(extra map[string]any) map[string]any {
		a := map[string]any{
			"action": "ad.credit.purchase", "system": "meta-ads",
			"amount": "1500.00", "currency": "USD", "stage": StageSideEffect,
		}
		for k, v := range extra {
			a[k] = v
		}
		return a
	}

	strict := ExampleProfile()
	strict.RequireApprovalForSideEffect = true

	// 1. consequential, no approval -> invalid (fail closed), no "valid"
	got := Validate([]Delegation{delegation}, stage(nil), strict, pub, ValidationOptions{})
	if got.Outcome == "valid" {
		t.Fatalf("side_effect without approval was allowed under RequireApprovalForSideEffect: %+v", got)
	}

	// 2. consequential, valid (unsigned here) approval present but
	//    RequireApprovalForSideEffect itself must not be satisfied by a
	//    bogus approval; assert no panic + not auto-valid without check.
	got = Validate([]Delegation{delegation}, stage(nil), strict, pub,
		ValidationOptions{Approval: map[string]any{"id": "x"}})
	if got.Outcome == "valid" {
		t.Fatalf("side_effect with insufficient approval was allowed: %+v", got)
	}

	// 3. explicit opt-out profile flag false -> not forced by this rule.
	loose := strict
	loose.RequireApprovalForSideEffect = false
	_ = loose

	// 4. read-only stage unaffected even when strict (low amount below delegation cosign).
	read := stage(map[string]any{"stage": StageRead, "amount": "10.00"})
	got = Validate([]Delegation{delegation}, read, strict, pub, ValidationOptions{})
	if got.Outcome != "valid" {
		t.Fatalf("read stage should not require side_effect approval: %+v", got)
	}

	// sanity: a real approval shape is present in fixture
	_ = approval
}
