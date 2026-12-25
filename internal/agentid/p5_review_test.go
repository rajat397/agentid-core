package agentid

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func p5RoleChain(t *testing.T) ([]Delegation, []byte, Signer) {
	t.Helper()
	signer, rootPub := newSigner(t, "p5r_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
		"predicates": []any{map[string]any{
			"type": "cosign_above", "path": "/attributes/amount", "value": "10",
			"actions": []any{"x.do"}, "approver_role": "finance-lead",
		}},
	}
	hop, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	return []Delegation{hop}, rootPub, signer
}

// P5-R04 (adversarial finding 1): compiled delegations pin the agent's
// verification key and an approval signed with that key is rejected.
func TestP5CompiledChainRejectsAgentKeyApproval(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	w, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	leaf := w.config.Chain[len(w.config.Chain)-1]
	actorKey := stringField(leaf.Actor, "verification_key")
	if actorKey == "" {
		t.Fatal("compiled delegation has no actor.verification_key")
	}
	signerPub, err := w.config.Signer.PublicKey(w.config.Signer.Kid())
	if err != nil {
		t.Fatal(err)
	}
	if !SamePublicKey(actorKey, signerPub) {
		t.Fatal("compiled actor verification_key does not match the receipt signer key")
	}
	action := map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads",
		"amount": 100, "currency": "USD",
		"resource_type": "ad_credit_account", "resource_id": "acme",
		"stage": StageSideEffect,
	}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	selfApproval, err := SignApproval(map[string]any{
		"id": "apr_self_compiled", "delegation_id": leaf.ID, "action": "ad.credit.purchase",
		"approver": "human-approver", "nonce": "n-self", "expires_at": "2030-01-01T00:00:00Z",
		"envelope_digest": digest,
	}, w.config.Signer)
	if err != nil {
		t.Fatal(err)
	}
	_, _, statusLookup, err := statusLookupFromToken(w.config.StatusToken, w.config.StatusKeys,
		w.config.Profile.MaxStatusAge, w.config.Profile.MaxClockSkew)
	if err != nil {
		fatalStatus := err
		t.Fatalf("compiled status token unusable: %v", fatalStatus)
	}
	result := Validate(w.config.Chain, action, w.config.Profile, w.config.RootKeyPEM, ValidationOptions{
		Approval: selfApproval, PublicKeys: w.config.Signer.PublicKeys(),
		StatusLookup: statusLookup,
	})
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "agent key") {
		t.Fatalf("approval signed with the compiled agent key accepted: %+v", result)
	}
}

// P5-R04 (adversarial finding 2): RequireTrustedApprover applies to cosign_above
// approvals too, not only the generic side_effect gate.
func TestP5CosignAboveHonorsRequireTrustedApprover(t *testing.T) {
	chain, rootPub, _ := p5RoleChain(t)
	action := map[string]any{"action": "x.do", "system": "sys", "amount": 100}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	trustedSigner, trustedPub := newSigner(t, "p5r_trusted")
	untrustedSigner, _ := newSigner(t, "p5r_untrusted")
	mkApproval := func(signer Signer) map[string]any {
		t.Helper()
		approval, err := SignApproval(map[string]any{
			"id": "apr_role", "delegation_id": chain[0].ID, "action": "x.do",
			"approver": "carol", "nonce": "n-role", "expires_at": "2030-01-01T00:00:00Z",
			"envelope_digest": digest,
		}, signer)
		if err != nil {
			t.Fatal(err)
		}
		return approval
	}
	roles := map[string]string{"carol": "finance-lead"}
	keys := map[string]string{"carol": string(trustedPub)}

	untrusted := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: mkApproval(untrustedSigner), ApproverRoles: roles,
		RequireTrustedApprover: true, TrustedApproverKeys: keys,
	})
	if untrusted.Outcome == "valid" || !strings.Contains(untrusted.Reason, "trusted key") {
		t.Fatalf("untrusted signer accepted on cosign_above: %+v", untrusted)
	}
	trusted := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: mkApproval(trustedSigner), ApproverRoles: roles,
		RequireTrustedApprover: true, TrustedApproverKeys: keys,
	})
	if trusted.Outcome != "valid" {
		t.Fatalf("trusted role-bearing approver rejected: %+v", trusted)
	}
}

// P5-R01/R04/R06 (adversarial finding 3): a verified OIDC subject is the
// approver identity used for actor-distinctness and role lookup.
func TestP5OIDCSubjectIsApproverIdentity(t *testing.T) {
	chain, rootPub, _ := p5RoleChain(t)
	action := map[string]any{"action": "x.do", "system": "sys", "amount": 100}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	reviewer, reviewerPub := newSigner(t, "p5r_reviewer")
	wf := NewApprovalWorkflow()
	approveAs := func(subject string) map[string]any {
		t.Helper()
		req, err := wf.Request("x.do", "sys", chain[0].ID, digest, "recertification", "r")
		if err != nil {
			t.Fatal(err)
		}
		approved, err := wf.ReviewWithAssertion(req.ID, true, reviewer, "", map[string]any{
			"source": "oidc", "issuer": "https://idp.example", "subject": subject,
		})
		if err != nil {
			t.Fatal(err)
		}
		return approved.Approval
	}
	carol := approveAs("carol")
	if stringField(carol, "approver") != "carol" {
		t.Fatalf("OIDC subject is not the approver identity: %v", carol["approver"])
	}
	roles := map[string]string{"carol": "finance-lead", "mallory": "engineer"}
	trusted := map[string]string{"carol": string(reviewerPub)}
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: carol, ApproverRoles: roles, RequireTrustedApprover: true, TrustedApproverKeys: trusted,
	}); result.Outcome != "valid" {
		t.Fatalf("OIDC role holder with trusted key rejected: %+v", result)
	}
	mallory := approveAs("mallory")
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: mallory, ApproverRoles: roles,
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "holds role") {
		t.Fatalf("OIDC subject with wrong role accepted: %+v", result)
	}
	actorApproval := approveAs("agent")
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: actorApproval, ApproverRoles: map[string]string{"agent": "finance-lead"},
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "must not equal actor") {
		t.Fatalf("OIDC subject equal to actor accepted: %+v", result)
	}
}

// P5-R04 (adversarial finding 5): a role-bearing approval rule without an
// amount threshold is refused at compile instead of silently dropped.
func TestP5CompileRefusesNonAmountApprovalRule(t *testing.T) {
	m := v1MandateStruct(t, map[string]any{
		"agent_id": "a",
		"allow": map[string]any{"permissions": []any{
			map[string]any{"effect": "write", "action": "refund", "system": "zendesk"},
		}},
		"require_approval": []any{
			map[string]any{"system": "zendesk", "approver_role": "finance-lead"},
		},
	})
	tools := []ToolMapping{{Name: "r", Action: "refund", System: "zendesk",
		AllowedArgs: []string{"amount"}, Stage: StageSideEffect}}
	if _, _, _, _, err := mandateConstraints(m, tools); err == nil ||
		!strings.Contains(err.Error(), "no amount_above") {
		t.Fatalf("non-amount approval rule was silently accepted: %v", err)
	}
}

// P5-R02 (adversarial finding 6): reserved-key attempts are flagged even when
// the call is denied (validation denial and early kill-switch denial).
func TestP5ReservedKeyFlaggedOnDenial(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	resp := callRPC(wrapper, 1, map[string]any{
		"amount": 5000, "currency": "USD", "account": "acct_1",
		"principal": map[string]any{"kind": "human", "issuer": "https://evil", "subject": "attacker"},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatal("over-limit call was allowed")
	}
	receipt := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	raw, err := CanonicalJSON(receipt.Decision["obligations"])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"type":"reserved_key_ignored"`) ||
		!strings.Contains(string(raw), `"principal"`) {
		t.Fatalf("denied call receipt does not flag reserved principal: %s", raw)
	}

	// Early kill-switch denial also carries the flag.
	activator, _ := newSigner(t, "p5r_ks")
	ks := NewKillSwitchStore("", nil)
	if _, err := ks.Activate("fleet", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	wrapper.config.KillSwitches = ks
	resp = callRPC(wrapper, 2, map[string]any{
		"amount": 100, "currency": "USD", "account": "acct_1", "principal": "attacker",
	})
	if AsMap(resp["error"]) == nil {
		t.Fatal("kill-switched call was allowed")
	}
	receipt = wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	raw, err = CanonicalJSON(receipt.Decision["obligations"])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"type":"reserved_key_ignored"`) ||
		!strings.Contains(string(raw), `"principal"`) {
		t.Fatalf("kill-switch denial receipt does not flag reserved principal: %s", raw)
	}
}

// P5-R02 (adversarial finding 7): approval_request_id is a consumed reference,
// never reported as an ignored reserved key.
func TestP5ApprovalRequestIDNotFlaggedAsReserved(t *testing.T) {
	got := ReservedKeyAttempts(map[string]any{
		"approval_request_id": "req_1", "principal": "attacker",
	})
	if len(got) != 1 || got[0] != "principal" {
		t.Fatalf("ReservedKeyAttempts = %v, want [principal]", got)
	}
}

// P5-R04/R06 (adversarial finding 9): malformed approver registry entries fail
// closed, and the verified registry document is read once.
func TestP5ApproverRegistryRejectsMalformedEntries(t *testing.T) {
	signer, _ := newSigner(t, "p5r_registry")
	pub, err := signer.PublicKey(signer.Kid())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]map[string]any{
		"non-object entry": {"entries": []any{"not-an-object"}},
		"missing id":       {"entries": []any{map[string]any{"role": "finance"}}},
		"duplicate id": {"entries": []any{
			map[string]any{"id": "carol", "role": "finance"},
			map[string]any{"id": "carol", "role": "security"},
		}},
		"non-string role": {"entries": []any{map[string]any{"id": "carol", "role": 42}}},
		"bad public key":  {"entries": []any{map[string]any{"id": "carol", "public_key": "not-a-key"}}},
	}
	for name, body := range cases {
		doc := map[string]any{"id": "reg1", "version": 1, "entries": body["entries"]}
		digest, err := approverRegistryDigest(doc)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "registry.json")
		writeJSONDoc(t, path, doc)
		if _, _, err := loadVerifiedApproverRegistry(&RegistryRef{ID: "reg1", Version: 1, Digest: digest}, path); err == nil {
			t.Errorf("%s: malformed registry accepted", name)
		}
	}
	validDoc := map[string]any{"id": "reg1", "version": 1, "entries": []any{
		map[string]any{"id": "carol", "role": "finance", "public_key": string(pub)},
	}}
	digest, err := approverRegistryDigest(validDoc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "registry.json")
	writeJSONDoc(t, path, validDoc)
	roles, keys, err := loadVerifiedApproverRegistry(&RegistryRef{ID: "reg1", Version: 1, Digest: digest}, path)
	if err != nil || roles["carol"] != "finance" || keys["carol"] != string(pub) {
		t.Fatalf("valid registry not loaded: roles=%v keys=%v err=%v", roles, keys, err)
	}
}

// P5-R04 (adversarial confirmation finding 1): every unprojectable approval
// rule is refused at compile, even when no allowed tool accepts `amount`.
func TestP5CompileRefusesApprovalRuleWithoutAmountTool(t *testing.T) {
	tools := []ToolMapping{{Name: "del", Action: "delete.thing", System: "zendesk",
		AllowedArgs: []string{"thing_id"}, Stage: StageSideEffect}}
	for name, rule := range map[string]map[string]any{
		"no amount_above": {"system": "zendesk", "approver_role": "finance-lead"},
		"no amount tool":  {"system": "zendesk", "amount_above": map[string]any{"value": "10.00", "currency": "USD"}, "approver_role": "finance-lead"},
	} {
		m := v1MandateStruct(t, map[string]any{
			"agent_id": "a",
			"allow": map[string]any{"permissions": []any{
				map[string]any{"effect": "delete", "action": "delete.thing", "system": "zendesk"},
			}},
			"require_approval": []any{rule},
		})
		_, _, _, _, err := mandateConstraints(m, tools)
		want := map[string]string{
			"no amount_above": "no amount_above",
			"no amount tool":  "matches no amount-bearing allowed tool",
		}[name]
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err=%v want containing %q", name, err, want)
		}
	}
}

// P5-R02 (adversarial confirmation finding 2): reserved-key attempts are
// flagged on unknown-tool, stale-bundle and pending-approval denials too.
func TestP5ReservedKeyFlaggedOnEarlyDenials(t *testing.T) {
	checkLedgerFlag := func(t *testing.T, wrapper *MCPWrapper, label string) {
		t.Helper()
		if len(wrapper.ledger.Receipts) == 0 {
			t.Fatalf("%s: no denial receipt minted", label)
		}
		receipt := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
		raw, err := CanonicalJSON(receipt.Decision["obligations"])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"type":"reserved_key_ignored"`) ||
			!strings.Contains(string(raw), `"principal"`) {
			t.Fatalf("%s: denial receipt does not flag reserved principal: %s", label, raw)
		}
	}

	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	unknown := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "no_such_tool",
			"arguments": map[string]any{"principal": "attacker"}},
	})
	if AsMap(unknown["error"]) == nil {
		t.Fatal("unknown tool allowed")
	}
	checkLedgerFlag(t, wrapper, "unknown tool")

	staleWrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	staleWrapper.config.BundleIssuedAt = time.Now().Add(-2 * time.Hour)
	staleWrapper.config.BundleTTL = time.Hour
	stale := callRPC(staleWrapper, 1, map[string]any{
		"amount": 100, "currency": "USD", "account": "acct_1", "principal": "attacker",
	})
	if AsMap(stale["error"]) == nil {
		t.Fatal("stale bundle allowed")
	}
	checkLedgerFlag(t, staleWrapper, "stale bundle")

	approvalWrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wf := NewApprovalWorkflow()
	pendingReq, err := wf.Request("ad.credit.purchase", "meta-ads", "dlg_1", "digest", "recertification", "review")
	if err != nil {
		t.Fatal(err)
	}
	approvalWrapper.config.ApprovalWorkflow = wf
	pending := callRPC(approvalWrapper, 1, map[string]any{
		"amount": 100, "currency": "USD", "account": "acct_1",
		"approval_request_id": pendingReq.ID, "principal": "attacker",
	})
	if AsMap(pending["error"]) == nil {
		t.Fatal("pending approval request allowed")
	}
	checkLedgerFlag(t, approvalWrapper, "pending approval")
}

// P5-R01 (adversarial confirmation finding 3): a process-level approval token
// survives a config reload.
func TestP5ReloadPreservesApprovalAuthTokenOverride(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, dir)
	w.SetApprovalAuthToken("cli-approval-token")
	if err := w.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	w.mu.RLock()
	got := w.config.ApprovalAuthToken
	w.mu.RUnlock()
	if got != "cli-approval-token" {
		t.Fatalf("approval auth token after reload = %q, want cli-approval-token", got)
	}
}

// P5-R04 (adversarial confirmation finding 1): RequireTrustedApprover also
// governs the cosign_untrusted provenance-acknowledgement branch.
func TestP5CosignUntrustedHonorsRequireTrustedApprover(t *testing.T) {
	chain, rootPub, _ := buildChain(t, 1, nil)
	action := testAction()
	action["provenance"] = ProvenanceUntrusted
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	trustedSigner, trustedPub := newSigner(t, "p5u_trusted")
	untrustedSigner, _ := newSigner(t, "p5u_untrusted")
	mkApproval := func(signer Signer) map[string]any {
		t.Helper()
		approval, err := SignApproval(map[string]any{
			"id": "apr_untrusted", "delegation_id": chain[0].ID, "action": "support.ticket.resolve",
			"approver": "carol", "nonce": "n-untrusted", "expires_at": "2030-01-01T00:00:00Z",
			"envelope_digest": digest, "acknowledges_untrusted": true,
		}, signer)
		if err != nil {
			t.Fatal(err)
		}
		return approval
	}
	profile := ExampleProfile()
	profile.RequireTrustedProvenance = true
	trustedKeys := map[string]string{"carol": string(trustedPub)}
	if result := Validate(chain, action, profile, rootPub, ValidationOptions{
		Approval: mkApproval(untrustedSigner), RequireTrustedApprover: true,
		TrustedApproverKeys: trustedKeys,
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "trusted key") {
		t.Fatalf("untrusted signer accepted for cosign_untrusted acknowledgement: %+v", result)
	}
	if result := Validate(chain, action, profile, rootPub, ValidationOptions{
		Approval: mkApproval(trustedSigner), RequireTrustedApprover: true,
		TrustedApproverKeys: trustedKeys,
	}); result.Outcome != "valid" {
		t.Fatalf("trusted signer rejected for cosign_untrusted acknowledgement: %+v", result)
	}
}
