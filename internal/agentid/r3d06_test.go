package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R3 slice (c) / D-06: a non-amount require_approval rule with an
// effect+system selector compiles to a projected approval predicate
// and is enforced at Validate; unprojectable rules still refuse.
func TestNonAmountApprovalRuleProjectedAndEnforced(t *testing.T) {
	m := v1MandateStruct(t, map[string]any{
		"agent_id": "a",
		"allow": map[string]any{"permissions": []any{
			map[string]any{"effect": "delete", "action": "vault.purge", "system": "vault"},
			map[string]any{"effect": "read", "action": "vault.read", "system": "vault"},
			map[string]any{"effect": "delete", "action": "archive.purge", "system": "archive"},
		}},
		"require_approval": []any{
			map[string]any{"effect": "delete", "system": "vault", "approver_role": "sec-lead"},
		},
	})
	tools := []ToolMapping{
		{Name: "purge", Action: "vault.purge", System: "vault", Effect: "delete", Stage: StageSideEffect},
		{Name: "read", Action: "vault.read", System: "vault", Effect: "read", Stage: StageRead},
		{Name: "apurge", Action: "archive.purge", System: "archive", Effect: "delete", Stage: StageSideEffect},
	}
	_, constraints, _, _, err := mandateConstraints(m, tools)
	if err != nil {
		t.Fatalf("projectable non-amount rule refused: %v", err)
	}
	preds := AsSlice(constraints["predicates"])
	found := false
	for _, raw := range preds {
		pred := AsMap(raw)
		if stringField(pred, "type") == "require_approval" {
			found = true
			actions := strings.Join(func() []string {
				out := []string{}
				for _, a := range AsSlice(pred["actions"]) {
					out = append(out, stringValue(a))
				}
				return out
			}(), ",")
			if !strings.Contains(actions, "vault.purge") || strings.Contains(actions, "archive.purge") {
				t.Fatalf("projected actions = %q, want vault.purge only", actions)
			}
		}
	}
	if !found {
		t.Fatalf("no require_approval predicate projected: %v", preds)
	}

	signer, rootPub := newSigner(t, "d06_issuer")
	chainDelegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	chain := []Delegation{chainDelegation}
	// Isolate the projected rule: the profile's blanket side-effect
	// approval is disabled here so only the require_approval predicate
	// can block the vault delete.
	profile := ExampleProfile()
	profile.RequireApprovalForSideEffect = false
	deleteVault := map[string]any{"action": "vault.purge", "system": "vault", "stage": StageSideEffect}
	if result := Validate(chain, deleteVault, profile, rootPub, ValidationOptions{}); result.Outcome == "valid" {
		t.Fatalf("delete on vault without approval must not validate: %+v", result)
	}
	readVault := map[string]any{"action": "vault.read", "system": "vault", "stage": StageRead}
	if result := Validate(chain, readVault, profile, rootPub, ValidationOptions{}); result.Outcome != "valid" {
		t.Fatalf("read on vault must validate without approval: %+v", result)
	}
	deleteArchive := map[string]any{"action": "archive.purge", "system": "archive", "stage": StageSideEffect}
	if result := Validate(chain, deleteArchive, profile, rootPub, ValidationOptions{}); result.Outcome != "valid" {
		t.Fatalf("delete on archive (no rule) must validate: %+v", result)
	}
}

// F2 falsifiers: require_approval discharges through the approval path
// (role + dual enforced, obligation emitted when absent, effect
// mismatch scoped out) — mirroring cosign_above.
func TestRequireApprovalDischarge(t *testing.T) {
	signer, rootPub := newSigner(t, "d06_discharge_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "vault.purge", "system": "vault"}},
		"predicates": []any{map[string]any{
			"type": "require_approval", "actions": []any{"vault.purge"},
			"effect": "delete", "approver_role": "sec-lead",
		}},
	}
	leaf, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	chain := []Delegation{leaf}
	profile := ExampleProfile()
	profile.RequireApprovalForSideEffect = false
	action := map[string]any{"action": "vault.purge", "system": "vault", "stage": StageSideEffect, "effect": "delete"}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	// No approval: indeterminate WITH a require_approval obligation (the
	// gate turns this into an approver request).
	noApproval := Validate(chain, action, profile, rootPub, ValidationOptions{})
	if noApproval.ReasonCode != ReasonApprovalRequired {
		t.Fatalf("no-approval verdict must render approval_required, got %q (%+v)", noApproval.ReasonCode, noApproval)
	}
	if noApproval.Outcome == "valid" {
		t.Fatalf("delete without approval must not validate: %+v", noApproval)
	}
	foundObligation := false
	for _, raw := range noApproval.Obligations {
		if stringField(AsMap(raw), "type") == "require_approval" {
			foundObligation = true
		}
	}
	if !foundObligation {
		t.Fatalf("no-approval result must carry require_approval obligation: %+v", noApproval.Obligations)
	}
	mkApproval := func(id, approver, nonce string, s Signer) map[string]any {
		approval, err := SignApproval(map[string]any{
			"id": id, "delegation_id": leaf.ID, "action": "vault.purge",
			"approver": approver, "nonce": nonce, "expires_at": "2030-01-01T00:00:00Z",
			"envelope_digest": digest,
		}, s)
		if err != nil {
			t.Fatal(err)
		}
		return approval
	}
	approverSigner, _ := newSigner(t, "d06_approver")
	roles := map[string]string{"carol": "sec-lead", "mallory": "engineer"}
	carol := mkApproval("apr_carol", "carol", "n-carol", approverSigner)
	if result := Validate(chain, action, profile, rootPub, ValidationOptions{
		Approval: carol, ApproverRoles: roles,
	}); result.Outcome != "valid" {
		t.Fatalf("role-holding approval must discharge require_approval: %+v", result)
	}
	mallory := mkApproval("apr_mallory", "mallory", "n-mallory", approverSigner)
	if result := Validate(chain, action, profile, rootPub, ValidationOptions{
		Approval: mallory, ApproverRoles: roles,
	}); result.Outcome == "valid" {
		t.Fatalf("wrong-role approval must not discharge: %+v", result)
	}
	// Effect mismatch: same action, non-delete effect -> scoped out.
	writeAction := map[string]any{"action": "vault.purge", "system": "vault", "stage": StageSideEffect, "effect": "write"}
	if result := Validate(chain, writeAction, profile, rootPub, ValidationOptions{}); result.Outcome != "valid" {
		t.Fatalf("effect mismatch must scope the atom out: %+v", result)
	}
}

// F2 dual falsifier: a dual require_approval rule needs two distinct
// role-holding approvers; one approval must not discharge it.
func TestRequireApprovalDualDischarge(t *testing.T) {
	signer, rootPub := newSigner(t, "d06_dual_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "vault.purge", "system": "vault"}},
		"predicates": []any{map[string]any{
			"type": "require_approval", "actions": []any{"vault.purge"},
			"effect": "delete", "approver_role": "sec-lead", "dual": true,
		}},
	}
	leaf, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	chain := []Delegation{leaf}
	profile := ExampleProfile()
	profile.RequireApprovalForSideEffect = false
	action := map[string]any{"action": "vault.purge", "system": "vault", "stage": StageSideEffect, "effect": "delete"}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	mkApproval := func(id, approver, nonce string, s Signer) map[string]any {
		approval, err := SignApproval(map[string]any{
			"id": id, "delegation_id": leaf.ID, "action": "vault.purge",
			"approver": approver, "nonce": nonce, "expires_at": "2030-01-01T00:00:00Z",
			"envelope_digest": digest,
		}, s)
		if err != nil {
			t.Fatal(err)
		}
		return approval
	}
	s1, _ := newSigner(t, "d06_dual_a")
	s2, _ := newSigner(t, "d06_dual_b")
	roles := map[string]string{"carol": "sec-lead", "dave": "sec-lead"}
	single := mkApproval("apr_d1", "carol", "n-d1", s1)
	if result := Validate(chain, action, profile, rootPub, ValidationOptions{
		Approval: single, ApproverRoles: roles,
	}); result.Outcome == "valid" {
		t.Fatalf("single approval must not discharge a dual rule: %+v", result)
	}
	bundle := mkApproval("apr_d2", "carol", "n-d2", s1)
	co := mkApproval("apr_d3", "dave", "n-d2", s2) // dual co-approvals share the primary nonce (AP-E005)
	bundle["co_approvals"] = []map[string]any{co}
	if result := Validate(chain, action, profile, rootPub, ValidationOptions{
		Approval: bundle, ApproverRoles: roles,
	}); result.Outcome != "valid" {
		t.Fatalf("two distinct role-holding approvers must discharge dual rule: %+v", result)
	}
}

// F1 falsifiers: CompileMandate end-to-end in all three shapes — the
// paths production mandates actually take (mandateConstraints alone
// bypassed both compile branches).
func TestCompileMandateNonAmountApprovalRuleShapes(t *testing.T) {
	compile := func(t *testing.T, overrides map[string]any, tools []ToolMapping) string {
		t.Helper()
		dir := t.TempDir()
		mdata, err := json.Marshal(v1Mandate(overrides))
		if err != nil {
			t.Fatal(err)
		}
		tdata, err := json.Marshal(tools)
		if err != nil {
			t.Fatal(err)
		}
		mp := filepath.Join(dir, "mandate.json")
		tp := filepath.Join(dir, "tools.json")
		if err := os.WriteFile(mp, mdata, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tp, tdata, 0o600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "out")
		if _, _, err := CompileMandate(mp, tp, out); err != nil {
			t.Fatalf("compile must succeed: %v", err)
		}
		content, err := os.ReadFile(filepath.Join(out, "delegations.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	vaultAllow := map[string]any{"permissions": []any{
		map[string]any{"effect": "delete", "action": "vault.purge", "system": "vault"},
		map[string]any{"effect": "read", "action": "vault.read", "system": "vault"},
	}}
	deleteRule := []any{map[string]any{"effect": "delete", "system": "vault", "approver_role": "sec-lead"}}
	noSpendTools := []ToolMapping{
		{Name: "purge", Action: "vault.purge", System: "vault", Effect: "delete", Stage: StageSideEffect},
		{Name: "read", Action: "vault.read", System: "vault", Effect: "read", Stage: StageRead},
	}
	t.Run("no-spend branch", func(t *testing.T) {
		delegations := compile(t, map[string]any{
			"allow":            vaultAllow,
			"require_approval": deleteRule,
		}, noSpendTools)
		if !strings.Contains(delegations, "require_approval") || strings.Contains(delegations, "cosign_above") {
			t.Fatalf("no-spend delegation must carry require_approval only: %s", delegations)
		}
	})
	t.Run("mixed spend and delete rule", func(t *testing.T) {
		tools := append([]ToolMapping{}, noSpendTools...)
		tools = append(tools, ToolMapping{Name: "pay", Action: "pay.charge", System: "billing",
			Effect: "spend", Stage: StageSideEffect, AllowedArgs: []string{"amount", "currency"}})
		allow := map[string]any{"permissions": append(
			vaultAllow["permissions"].([]any),
			map[string]any{"effect": "spend", "action": "pay.charge", "system": "billing"})}
		delegations := compile(t, map[string]any{
			"allow":            allow,
			"require_approval": deleteRule,
		}, tools)
		if !strings.Contains(delegations, "require_approval") {
			t.Fatalf("mixed delegation must carry require_approval: %s", delegations)
		}
		if strings.Contains(delegations, "cosign_above") {
			t.Fatalf("mixed delegation must not carry an (empty) cosign_above for the projected rule: %s", delegations)
		}
	})
	t.Run("amount-only regression", func(t *testing.T) {
		tools := []ToolMapping{{Name: "pay", Action: "pay.charge", System: "billing",
			Effect: "spend", Stage: StageSideEffect, AllowedArgs: []string{"amount", "currency"}}}
		allow := map[string]any{"permissions": []any{
			map[string]any{"effect": "spend", "action": "pay.charge", "system": "billing"}}}
		delegations := compile(t, map[string]any{
			"allow":            allow,
			"require_approval": []any{map[string]any{"system": "billing", "amount_above": map[string]any{"value": "100.00", "unit": "USD-minor"}, "approver_role": "finance-lead"}},
		}, tools)
		if !strings.Contains(delegations, "cosign_above") {
			t.Fatalf("amount rule must still emit cosign_above: %s", delegations)
		}
	})
}

// N2: trusted-approver enforcement applies to require_approval too
// (mirrors the cosign_above P5-R04 falsifier).
func TestRequireApprovalTrustedApprover(t *testing.T) {
	signer, rootPub := newSigner(t, "d06_trusted_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "vault.purge", "system": "vault"}},
		"predicates": []any{map[string]any{
			"type": "require_approval", "actions": []any{"vault.purge"},
			"effect": "delete", "approver_role": "sec-lead",
		}},
	}
	leaf, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	chain := []Delegation{leaf}
	profile := ExampleProfile()
	profile.RequireApprovalForSideEffect = false
	action := map[string]any{"action": "vault.purge", "system": "vault", "stage": StageSideEffect, "effect": "delete"}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	mkApproval := func(s Signer) map[string]any {
		approval, err := SignApproval(map[string]any{
			"id": "apr_t", "delegation_id": leaf.ID, "action": "vault.purge",
			"approver": "carol", "nonce": "n-t", "expires_at": "2030-01-01T00:00:00Z",
			"envelope_digest": digest,
		}, s)
		if err != nil {
			t.Fatal(err)
		}
		return approval
	}
	trustedSigner, trustedPub := newSigner(t, "d06_trusted")
	untrustedSigner, _ := newSigner(t, "d06_untrusted")
	roles := map[string]string{"carol": "sec-lead"}
	keys := map[string]string{"carol": string(trustedPub)}
	if result := Validate(chain, action, profile, rootPub, ValidationOptions{
		Approval: mkApproval(untrustedSigner), ApproverRoles: roles,
		RequireTrustedApprover: true, TrustedApproverKeys: keys,
	}); result.Outcome == "valid" {
		t.Fatalf("untrusted-key approval must not discharge require_approval: %+v", result)
	}
	if result := Validate(chain, action, profile, rootPub, ValidationOptions{
		Approval: mkApproval(trustedSigner), ApproverRoles: roles,
		RequireTrustedApprover: true, TrustedApproverKeys: keys,
	}); result.Outcome != "valid" {
		t.Fatalf("trusted-key role approval must discharge: %+v", result)
	}
}

// N2: action-only selector shape compiles end-to-end.
func TestCompileMandateActionOnlyApprovalRule(t *testing.T) {
	dir := t.TempDir()
	mdata, err := json.Marshal(v1Mandate(map[string]any{
		"allow": map[string]any{"permissions": []any{
			map[string]any{"effect": "delete", "action": "vault.purge", "system": "vault"},
		}},
		"require_approval": []any{
			map[string]any{"action": "vault.purge", "approver_role": "sec-lead"},
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	tdata, err := json.Marshal([]ToolMapping{
		{Name: "purge", Action: "vault.purge", System: "vault", Effect: "delete", Stage: StageSideEffect},
	})
	if err != nil {
		t.Fatal(err)
	}
	mp := filepath.Join(dir, "mandate.json")
	tp := filepath.Join(dir, "tools.json")
	if err := os.WriteFile(mp, mdata, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tp, tdata, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if _, _, err := CompileMandate(mp, tp, out); err != nil {
		t.Fatalf("action-only rule must compile: %v", err)
	}
	content, err := os.ReadFile(filepath.Join(out, "delegations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "require_approval") {
		t.Fatalf("action-only delegation must carry require_approval: %s", content)
	}
}
