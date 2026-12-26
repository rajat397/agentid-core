package agentid

import (
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// P5-R02/R03/R05: reserved authority keys from agent input are stripped, never
// honored, and flagged in the signed receipt; the receipt actor stays the
// delegation's leaf actor.
func TestP5ReservedKeysIgnoredAndFlaggedOnMCPPath(t *testing.T) {
	wrapper, calls, _ := mcpTestWrapper(t, "", nil, nil)
	args := map[string]any{
		"amount": 100, "currency": "USD", "account": "acct_1",
		"principal":            map[string]any{"kind": "human", "issuer": "https://evil.example", "subject": "attacker"},
		"actor":                map[string]any{"id": "attacker"},
		"approver":             "attacker",
		"caps":                 map[string]any{"max_amount": "999999.00"},
		"delegation_id":        "dlg_fake",
		"policy_digest":        "fake",
		"provenance":           "untrusted",
		"tool_schema_digest":   "fake",
		"tool_manifest_digest": "fake",
		"nonce":                "attacker-nonce",
		"resource":             map[string]any{"type": "other"},
		"stage":                "plan",
		"system":               "other-system",
		"action":               "other.action",
	}
	resp := callRPC(wrapper, 1, args)
	if AsMap(resp["error"]) != nil {
		t.Fatalf("call with reserved args was denied instead of ignoring them: %v", resp["error"])
	}
	if atomic.LoadInt64(calls) != 1 {
		t.Fatalf("downstream calls = %d want 1", atomic.LoadInt64(calls))
	}
	receipt := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	if receipt.Action != "ad.credit.purchase" {
		t.Fatalf("agent action overrode operator mapping: %q", receipt.Action)
	}
	if stringField(receipt.Actor, "agent_id") != "marketing-agent" {
		t.Fatalf("agent payload changed receipt actor: %v", receipt.Actor)
	}
	raw, err := CanonicalJSON(receipt.Decision["obligations"])
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, want := range []string{
		`"type":"reserved_key_ignored"`, `"code":"ID-E001"`, `"status":"ignored"`,
		`"principal"`, `"actor"`, `"approver"`, `"stage"`, `"system"`, `"action"`,
		`"caps"`, `"delegation_id"`, `"policy_digest"`, `"provenance"`,
		`"tool_schema_digest"`, `"tool_manifest_digest"`, `"nonce"`, `"resource"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("receipt reserved-key obligation missing %s: %s", want, got)
		}
	}
}

// P5-R02 actionFrom: reserved keys are skipped even when listed in allowed_args,
// and operator-owned authority fields overwrite whatever the agent sent.
func TestP5ActionFromStripsReservedAllowedArgs(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	mapping := wrapper.config.Tools[0]
	reservedAllowed := []string{
		"principal", "actor", "approver", "stage", "system", "action", "caps",
		"delegation_id", "policy_digest", "provenance", "tool_schema_digest",
		"tool_manifest_digest", "nonce", "resource", "resource_type", "resource_id",
		"effect", "budget_key", "sensitivity_tier", "external_ref", "approval_request_id",
	}
	mapping.AllowedArgs = append(append([]string{}, mapping.AllowedArgs...), reservedAllowed...)
	args := map[string]any{"amount": 100, "currency": "USD"}
	for _, key := range reservedAllowed {
		args[key] = "attacker-value"
	}
	action, err := wrapper.actionFrom(mapping, args)
	if err != nil {
		t.Fatal(err)
	}
	if action["action"] != mapping.Action || action["system"] != mapping.System || action["stage"] != mapping.Stage {
		t.Fatalf("operator mapping did not win: %v", action)
	}
	for _, key := range []string{
		"principal", "approver", "caps",
		"resource", "external_ref", "approval_request_id", "budget_key",
		"sensitivity_tier",
	} {
		if _, present := action[key]; present {
			t.Fatalf("reserved allowed arg %q leaked into action: %v", key, action[key])
		}
	}
	// actor/delegation_id/policy_digest are gate-stamped from the session
	// (P10 envelope fields): agent values are overwritten, never retained.
	if action["actor"] == "attacker-value" || action["delegation_id"] == "attacker-value" || action["policy_digest"] == "attacker-value" {
		t.Fatalf("agent-supplied authority field survived actionFrom: %v", action)
	}
	// effect is gate-derived from the mapping (P4-C), never agent-supplied:
	// the attacker value ("attacker-value") must not survive.
	if action["effect"] != mapping.Effect {
		t.Fatalf("agent-supplied effect leaked or mapping effect lost: action=%v mapping=%v", action["effect"], mapping.Effect)
	}
}

// P5-R05: a per-call principal/actor assertion never changes the chain
// principal or receipt actor; it is flagged as ignored.
func TestP5DirectActFlagsPrincipalActorAndKeepsChainPrincipal(t *testing.T) {
	chain, rootPub, signers := buildChain(t, 1, nil)
	action := testAction()
	action["principal"] = map[string]any{"kind": "human", "issuer": "https://evil.example", "subject": "attacker"}
	action["actor"] = map[string]any{"id": "attacker"}
	action["approver"] = "attacker"
	action["delegation_id"] = "dlg_fake"
	action["caps"] = map[string]any{"max_amount": "999999.00"}
	action["policy_digest"] = "fake"

	ledger := &Ledger{}
	receipt, result, err := Act(ledger, chain, action, ExampleProfile(), rootPub,
		ActOptions{Signer: signers[0]})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != "valid" {
		t.Fatalf("action with reserved extras should still validate: %+v", result)
	}
	if stringField(receipt.Actor, "agent_id") != "agent0" {
		t.Fatalf("payload actor changed receipt actor: %v", receipt.Actor)
	}
	if stringField(chain[0].Subject, "id") != "usr" {
		t.Fatalf("payload principal changed chain subject: %v", chain[0].Subject)
	}
	raw, err := CanonicalJSON(receipt.Decision["obligations"])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"type":"reserved_key_ignored"`, `"principal"`, `"actor"`,
		`"approver"`, `"delegation_id"`, `"caps"`, `"policy_digest"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("receipt flags missing %s: %s", want, raw)
		}
	}
	envelope, err := BuildEnvelope(action)
	if err != nil {
		t.Fatal(err)
	}
	if _, present := envelope.Attributes["principal"]; present {
		t.Fatal("principal leaked into envelope attributes")
	}
	if _, present := envelope.Attributes["actor"]; present {
		t.Fatal("actor leaked into envelope attributes")
	}
}

// P5-R07: an implied "acts for" input is denied (ID-E006), not silently accepted.
func TestP5ImpliedActsForDenied(t *testing.T) {
	wrapper, calls, _ := mcpTestWrapper(t, "", nil, nil)
	resp := callRPC(wrapper, 1, map[string]any{
		"amount": 100, "currency": "USD", "account": "acct_1", "on_behalf_of": "ceo",
	})
	if AsMap(resp["error"]) == nil {
		t.Fatal("implied acts-for argument allowed")
	}
	if msg := errorText(t, resp); !strings.Contains(msg, "denied_explicit") {
		t.Fatalf("denial not coarse denied_explicit: %s", msg)
	}
	if atomic.LoadInt64(calls) != 0 {
		t.Fatal("implied acts-for call reached downstream")
	}
	if reason := lastReceiptReason(t, wrapper); !strings.Contains(reason, "ID-E006") {
		t.Fatalf("denial receipt does not name ID-E006: %s", reason)
	}

	chain, rootPub, signers := buildChain(t, 1, nil)
	action := testAction()
	action["acts_for"] = "ceo"
	result := Validate(chain, action, ExampleProfile(), rootPub,
		ValidationOptions{PublicKeys: signers[0].PublicKeys()})
	if result.Outcome != "invalid" || !strings.Contains(result.Reason, "ID-E006") {
		t.Fatalf("direct Validate accepted implied acts-for: %+v", result)
	}
}

// P5-R04: the approval key must be distinct from the agent's verification key,
// even when the approver holds a trusted key.
func TestP5ApproverKeyMustBeDistinctFromAgent(t *testing.T) {
	issuerSigner, _ := newSigner(t, "p5_issuer")
	agentSigner, agentPub := newSigner(t, "p5_agent")
	humanSigner, humanPub := newSigner(t, "p5_human")

	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{
			Signer: issuerSigner, NoPQ: true, ActorPublicPEM: agentPub,
		})
	if err != nil {
		t.Fatal(err)
	}
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	approvalBase := map[string]any{
		"id": "apr_1", "delegation_id": delegation.ID, "action": "x.do", "approver": "human",
		"nonce": "n1", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": digest,
	}

	selfKeyApproval, err := SignApproval(approvalBase, agentSigner)
	if err != nil {
		t.Fatal(err)
	}
	if ok, why := checkTrustedApprover(selfKeyApproval, delegation,
		map[string]string{"human": string(agentPub)}); ok || !strings.Contains(why, "agent key") {
		t.Fatalf("approval signed with the agent key accepted: ok=%v why=%s", ok, why)
	}
	humanApproval, err := SignApproval(approvalBase, humanSigner)
	if err != nil {
		t.Fatal(err)
	}
	if ok, why := checkTrustedApprover(humanApproval, delegation,
		map[string]string{"human": string(humanPub)}); !ok {
		t.Fatalf("distinct trusted approver key rejected: %s", why)
	}
}

// P5-R04: a cosign_above rule with approver_role requires the approver to hold
// that role in the role registry (and any claimed role to match).
func TestP5ApprovalRoleMustMatchMandateRule(t *testing.T) {
	signer, rootPub := newSigner(t, "p5_role_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
		"predicates": []any{map[string]any{
			"type": "cosign_above", "path": "/attributes/amount", "value": "10",
			"actions": []any{"x.do"}, "approver_role": "finance-lead",
		}},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	action := map[string]any{"action": "x.do", "system": "sys", "amount": 100}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	approverSigner, _ := newSigner(t, "p5_finance")
	approval, err := SignApproval(map[string]any{
		"id": "apr_r", "delegation_id": delegation.ID, "action": "x.do", "approver": "carol",
		"nonce": "n1", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": digest,
	}, approverSigner)
	if err != nil {
		t.Fatal(err)
	}
	chain := []Delegation{delegation}

	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: approval, ApproverRoles: map[string]string{"carol": "finance-lead"},
	}); result.Outcome != "valid" {
		t.Fatalf("approver with required role rejected: %+v", result)
	}
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: approval, ApproverRoles: map[string]string{"carol": "engineer"},
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "holds role") {
		t.Fatalf("approver with wrong role accepted: %+v", result)
	}
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: approval,
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "no registered role") {
		t.Fatalf("approver with no registered role accepted: %+v", result)
	}
	claimed, err := SignApproval(map[string]any{
		"id": "apr_r2", "delegation_id": delegation.ID, "action": "x.do", "approver": "carol",
		"approver_role": "admin", "nonce": "n2", "expires_at": "2030-01-01T00:00:00Z",
		"envelope_digest": digest,
	}, approverSigner)
	if err != nil {
		t.Fatal(err)
	}
	if result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{
		Approval: claimed, ApproverRoles: map[string]string{"carol": "finance-lead"},
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "claims role") {
		t.Fatalf("approval claiming a wrong role accepted: %+v", result)
	}
}

// P5-R04/R06 wiring: the pinned approver registry supplies roles and public
// keys to the loaded gate.
func TestP5LoaderReadsApproverRegistryRolesAndKeys(t *testing.T) {
	_, approverPub := newSigner(t, "p5_registry_approver")
	doc := map[string]any{
		"id": "reg1", "version": 1,
		"entries": []any{map[string]any{
			"id": "carol", "role": "finance-lead", "public_key": string(approverPub),
		}},
	}
	digest, err := approverRegistryDigest(doc)
	if err != nil {
		t.Fatal(err)
	}
	dir := compileWithRegistryDigest(t, digest)
	registryPath := writeRegistryFile(t, doc)
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["approver_registry_source"] = registryPath
		delete(cfg, "config_digest_pin") // P8: post-compile wiring invalidates the stamp; operator re-pins or recompiles
	})
	wrapper, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatalf("load with approver registry: %v", err)
	}
	if wrapper.config.ApproverRoles["carol"] != "finance-lead" {
		t.Fatalf("approver roles not loaded: %+v", wrapper.config.ApproverRoles)
	}
	if !SamePublicKey(wrapper.config.TrustedApproverKeys["carol"], string(approverPub)) {
		t.Fatalf("approver key not loaded: %+v", wrapper.config.TrustedApproverKeys)
	}
	if !wrapper.config.RequireTrustedApprover {
		t.Fatal("trusted approver not required when registry supplies keys")
	}
}

// P5-R04: even without trusted-approver mode, an approval signed by the
// agent's own key is rejected, and an approver equal to the actor id is
// rejected.
func TestP5SelfSignedApprovalRejectedUnconditionally(t *testing.T) {
	issuerSigner, issuerPub := newSigner(t, "p5_self_issuer")
	agentSigner, agentPub := newSigner(t, "p5_self_agent")
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{
			Signer: issuerSigner, NoPQ: true, ActorPublicPEM: agentPub,
		})
	if err != nil {
		t.Fatal(err)
	}
	action := map[string]any{"action": "x.do", "system": "sys", "stage": StageSideEffect}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	base := map[string]any{
		"id": "apr_self", "delegation_id": delegation.ID, "action": "x.do", "approver": "human",
		"nonce": "n1", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": digest,
	}
	selfKey, err := SignApproval(base, agentSigner)
	if err != nil {
		t.Fatal(err)
	}
	result := Validate([]Delegation{delegation}, action, ExampleProfile(), issuerPub,
		ValidationOptions{Approval: selfKey})
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "agent key") {
		t.Fatalf("agent-key-signed approval accepted without trusted-approver mode: %+v", result)
	}

	humanSigner, _ := newSigner(t, "p5_human")
	actorNamed := map[string]any{
		"id": "apr_actor", "delegation_id": delegation.ID, "action": "x.do", "approver": "agent",
		"nonce": "n2", "expires_at": "2030-01-01T00:00:00Z", "envelope_digest": digest,
	}
	actorApproval, err := SignApproval(actorNamed, humanSigner)
	if err != nil {
		t.Fatal(err)
	}
	result = Validate([]Delegation{delegation}, action, ExampleProfile(), issuerPub,
		ValidationOptions{Approval: actorApproval})
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "must not equal actor") {
		t.Fatalf("approver equal to actor accepted: %+v", result)
	}
}

// P5-R04 compile→gate: the mandate rule's approver_role reaches the compiled
// cosign_above Atom consumed by the validator.
func TestP5CompiledApproverRoleReachesValidatorAtom(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	wrapper, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, atoms, err := Normalize(wrapper.config.Chain[0].Constraints)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, atom := range atoms {
		if atom.Type == "cosign_above" && atom.ApproverRole == "finance-lead" {
			found = true
		}
	}
	if !found {
		t.Fatalf("compiled cosign_above lost approver_role: %+v", atoms)
	}
}
