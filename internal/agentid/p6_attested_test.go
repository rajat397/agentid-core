package agentid

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rajat397/agentid-core/attest"
)

func p6Attestation(t *testing.T, method, domain string, actorKey []byte, validFor time.Duration) attest.Attestation {
	t.Helper()
	now := time.Now().UTC()
	return attest.Attestation{
		Method:           method,
		SPIFFEID:         "spiffe://" + domain + "/agent/p6",
		CredentialDigest: attest.CredentialDigest(actorKey),
		TrustDomain:      domain,
		VerifiedAt:       now.Format(timeLayout),
		ValidUntil:       now.Add(validFor).Format(timeLayout),
		Evidence:         method + " test attestor",
	}
}

func p6Chain(t *testing.T, att attest.Attestation, actorKey []byte, subject ...string) ([]Delegation, []byte) {
	t.Helper()
	issuer, pub := newSigner(t, "p6_issuer")
	chain, delegatedPub := p6ChainWithIssuer(t, issuer, att, actorKey, subject...)
	_ = pub
	return chain, delegatedPub
}

func p6ChainWithIssuer(t *testing.T, issuer Signer, att attest.Attestation, actorKey []byte, subject ...string) ([]Delegation, []byte) {
	t.Helper()
	subjectID := "u"
	if len(subject) > 0 {
		subjectID = subject[0]
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": subjectID}, "agent",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: issuer, NoPQ: true, ActorPublicPEM: actorKey,
			Attestor: staticAttestor{attestation: att},
		})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := issuer.PublicKey(issuer.Kid())
	if err != nil {
		t.Fatal(err)
	}
	return []Delegation{delegation}, []byte(pub)
}

func p6Wrapper(t *testing.T, chain []Delegation, rootPub []byte, mutate func(*MCPWrapperConfig)) *MCPWrapper {
	t.Helper()
	signer, _ := newSigner(t, "p6_wrapper_signer")
	config := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "update_ticket", Action: "support.ticket.resolve", System: "zendesk",
			ResourceType: "ticket", ResourceIDField: "ticket_id",
			AllowedArgs: []string{"ticket_id"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, DownstreamURL: "http://127.0.0.1:1/", DownstreamMethod: "POST",
		}},
		Chain: chain, Profile: mcpTestProfile(), RootKeyPEM: rootPub, Signer: signer,
	}
	if mutate != nil {
		mutate(&config)
	}
	wrapper, err := NewMCPWrapper(config)
	if err != nil {
		t.Fatal(err)
	}
	return wrapper
}

// P6-R01: production (fleet=production) refuses dev attestations at startup;
// the same chain loads in a non-production fleet. The dev method is stamped
// by the DevAttestor type itself and cannot be renamed away by caller fields.
func TestP6ProductionRejectsDevAttestorAtStartup(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_r01")
	actorKey := subPubBytes(t, agentSigner)
	delegation, pub := attestedDelegation(t, attest.DevAttestor{
		SPIFFEID: "spiffe://example.trust/agent/attested", PublicKey: actorKey,
	}, actorKey)

	_ = p6Wrapper(t, []Delegation{delegation}, pub, nil)

	devSigner, _ := newSigner(t, "p6_prod_signer")
	_, prodPub := newSigner(t, "p6_prod_pub")
	_ = prodPub
	rawSigner, rawPub := devSigner.SignRaw, devSigner.PublicKeys()
	_ = rawSigner
	_ = rawPub
	externalSigner := NewExternalSigner("p6_ext", string(devSigner.PublicKeys()[devSigner.Kid()]),
		func(b []byte) ([]byte, error) { v, err := devSigner.SignRaw(b); return []byte(v), err })
	config := MCPWrapperConfig{
		Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: pub,
		Signer: externalSigner, Fleet: "production",
		Tools: []ToolMapping{{Name: "x", Action: "support.ticket.resolve", System: "zendesk",
			ResourceType: "ticket", Stage: StageSideEffect}},
	}
	if _, err := NewMCPWrapper(config); err == nil ||
		!strings.Contains(err.Error(), "WA-E005") {
		t.Fatalf("production accepted a dev attestation: %v", err)
	}
}

// P6-R04: the trust domain must be allowlisted at the gate; an unlisted (or
// payload-supplied) domain is denied.
func TestP6TrustDomainAllowlist(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_r04")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	chain, pub := p6Chain(t, att, actorKey)

	allowed := p6Wrapper(t, chain, pub, func(c *MCPWrapperConfig) {
		c.TrustDomainAllowlist = []string{"example.trust"}
	})
	if _, result, err := Act(allowed.ledger, chain, testAction(), ExampleProfile(), pub, ActOptions{
		Signer: allowed.config.Signer, TrustDomainAllowlist: allowed.config.TrustDomainAllowlist,
	}); err != nil || result.Outcome != "valid" {
		t.Fatalf("allowlisted domain rejected: result=%+v err=%v", result, err)
	}

	denied := p6Wrapper(t, chain, pub, func(c *MCPWrapperConfig) {
		c.TrustDomainAllowlist = []string{"other.trust"}
	})
	if _, result, err := Act(denied.ledger, chain, testAction(), ExampleProfile(), pub, ActOptions{
		Signer: denied.config.Signer, TrustDomainAllowlist: denied.config.TrustDomainAllowlist,
	}); err != nil || result.Outcome == "valid" || !strings.Contains(result.Reason, "WA-E003") {
		t.Fatalf("unlisted trust domain accepted: result=%+v err=%v", result, err)
	}
}

// P6-R02: attestation older than the declared max age is denied even before
// its ValidUntil, and a missing VerifiedAt is tolerated only for legacy data
// outside the max-age contract.
func TestP6AttestationMaxAge(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_r02")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, 2*time.Hour)
	att.VerifiedAt = time.Now().UTC().Add(-2 * time.Hour).Format(timeLayout)
	chain, pub := p6Chain(t, att, actorKey)
	signer, _ := newSigner(t, "p6_r02_signer")

	result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys, MaxAttestationAgeSeconds: 300,
	})
	_ = signer
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "WA-E002") {
		t.Fatalf("stale attestation accepted: %+v", result)
	}
}

// P6-R03: the signed receipt carries the attestation digest; tampering with
// it breaks ledger verification.
func TestP6ReceiptBindsAttestationDigest(t *testing.T) {
	signer, _ := newSigner(t, "p6_agent_r03")
	actorKey := subPubBytes(t, signer)
	delegation, pub := attestedDelegation(t, attest.DevAttestor{
		SPIFFEID: "spiffe://example.trust/agent/r03", PublicKey: actorKey,
	}, actorKey)
	ledger := &Ledger{}
	receipt, result, err := Act(ledger, []Delegation{delegation}, testAction(), ExampleProfile(), pub,
		ActOptions{Signer: signer})
	if err != nil || result.Outcome != "valid" {
		t.Fatalf("attested action rejected: result=%+v err=%v", result, err)
	}
	if stringField(receipt.Actor, "attestation_digest") == "" {
		t.Fatal("receipt missing attestation_digest")
	}
	receipt.Actor["attestation_digest"] = "tampered"
	if problems := ledger.VerifyChain(signer.PublicKeys()); len(problems) == 0 {
		t.Fatal("tampered attestation_digest still verifies")
	}
}

// P6-R05: an attestation recorded for one delegation/session cannot be
// replayed under a different delegation; same-session reuse is idempotent.
func TestP6AttestationReplayAcrossDelegationsDenied(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_r05")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	p6Issuer, issuerPub := newSigner(t, "p6_issuer")
	chainA, pubA := p6ChainWithIssuer(t, p6Issuer, att, actorKey)
	chainB, delegatedPubB := p6ChainWithIssuer(t, p6Issuer, att, actorKey, "u-second")
	_ = delegatedPubB
	_ = issuerPub
	if chainA[0].ID == chainB[0].ID {
		t.Fatal("test setup: delegations share an id")
	}
	seen := map[string]string{}
	bind := func(digestKey, delegationID string) error {
		if prior, ok := seen[digestKey]; ok && prior != delegationID {
			return errAttestationReplay
		}
		seen[digestKey] = delegationID
		return nil
	}
	_ = bind
	opts := ValidationOptions{AttestationReplay: func(digest, delegationID string) error {
		if prior, ok := seen[digest]; ok && prior != delegationID {
			return errAttestationReplay
		}
		seen[digest] = delegationID
		return nil
	}}
	_ = pubA
	if result := Validate(chainA, testAction(), ExampleProfile(), pubA, opts); result.Outcome != "valid" {
		t.Fatalf("first attested chain rejected: %+v", result)
	}
	if result := Validate(chainA, testAction(), ExampleProfile(), pubA, opts); result.Outcome != "valid" {
		t.Fatalf("same-session attestation reuse rejected: %+v", result)
	}
	result := Validate(chainB, testAction(), ExampleProfile(), pubA, opts)
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "WA-E004") {
		t.Fatalf("replayed attestation under another delegation accepted: %+v", result)
	}
}

// P6-R02/R04: attestation data in agent arguments is stripped and flagged,
// never consulted.
func TestP6PayloadAttestationIgnoredAndFlagged(t *testing.T) {
	wrapper, calls, _ := mcpTestWrapper(t, "", nil, nil)
	resp := callRPC(wrapper, 1, map[string]any{
		"amount": 100, "currency": "USD", "account": "acct_1",
		"attestation": map[string]any{"spiffe_id": "spiffe://evil.invalid/agent"},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("call with payload attestation denied instead of ignoring it: %v", resp["error"])
	}
	if atomic.LoadInt64(calls) != 1 {
		t.Fatalf("downstream calls = %d want 1", atomic.LoadInt64(calls))
	}
	receipt := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	raw, err := CanonicalJSON(receipt.Decision["obligations"])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"attestation"`) {
		t.Fatalf("payload attestation not flagged: %s", raw)
	}
}
