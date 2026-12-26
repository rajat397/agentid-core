package agentid

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
		Signer: externalSigner, Fleet: "production", ApprovalStoreDir: t.TempDir(),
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
	seen := map[string]attestationBinding{}
	check := func(digest, nonce, delegationID string, expiresAt time.Time, commit bool) error {
		key := digest + "\x00" + nonce
		if prior, ok := seen[key]; ok && prior.delegationID != delegationID {
			return errAttestationReplay
		}
		if commit {
			seen[key] = attestationBinding{delegationID: delegationID, expiresAt: expiresAt}
		}
		return nil
	}
	bind := func(bindings []AttestationBinding) error {
		for _, b := range bindings {
			if err := check(b.Digest, b.Nonce, b.DelegationID, b.ExpiresAt, true); err != nil {
				return err
			}
		}
		return nil
	}
	opts := ValidationOptions{AttestationReplay: check}
	// Binding happens in Act after a valid decision; Validate alone is
	// read-only. First valid Act binds chain A's attestation.
	receiptSigner, _ := newSigner(t, "p6_receipt_signer")
	if _, result, err := Act(&Ledger{}, chainA, testAction(), ExampleProfile(), pubA, ActOptions{
		Signer: receiptSigner, AttestationReplay: check, AttestationBind: bind,
	}); err != nil || result.Outcome != "valid" {
		t.Fatalf("first attested Act rejected: result=%+v err=%v", result, err)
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

// P6-R01/R02 (adversarial findings 2+3): renamed dev evidence and unknown
// methods are rejected in production; empty digest/verified_at fail closed.
func TestP6ProductionRejectsRenamedAndUnknownMethods(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_rename")
	actorKey := subPubBytes(t, agentSigner)
	cases := map[string]attest.Attestation{
		"dev evidence with spire method": {
			Method: "spire", SPIFFEID: "spiffe://example.trust/agent/x",
			CredentialDigest: attest.CredentialDigest(actorKey), TrustDomain: "example.trust",
			VerifiedAt: time.Now().UTC().Format(timeLayout),
			ValidUntil: time.Now().Add(time.Hour).Format(timeLayout),
			Evidence:   "dev-attestor (NOT FOR PRODUCTION)",
		},
		"unknown method": {
			Method: "evil", SPIFFEID: "spiffe://example.trust/agent/x",
			CredentialDigest: attest.CredentialDigest(actorKey), TrustDomain: "example.trust",
			VerifiedAt: time.Now().UTC().Format(timeLayout),
			ValidUntil: time.Now().Add(time.Hour).Format(timeLayout),
			Evidence:   "custom",
		},
		"empty method": {
			SPIFFEID:         "spiffe://example.trust/agent/x",
			CredentialDigest: attest.CredentialDigest(actorKey), TrustDomain: "example.trust",
			VerifiedAt: time.Now().UTC().Format(timeLayout),
			ValidUntil: time.Now().Add(time.Hour).Format(timeLayout),
			Evidence:   "custom",
		},
	}
	for name, att := range cases {
		chain, pub := p6Chain(t, att, actorKey)
		result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
			Production: true, PublicKeys: chain[0].SignerKeys,
		})
		if result.Outcome == "valid" {
			t.Errorf("%s: production accepted attestation %+v", name, att)
		}
	}
}

func TestP6EmptyAttestationFieldsFailClosed(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_empty")
	actorKey := subPubBytes(t, agentSigner)

	noDigest := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	noDigest.CredentialDigest = ""
	chain, pub := p6Chain(t, noDigest, actorKey)
	if result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys,
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "credential digest") {
		t.Fatalf("empty credential digest accepted: %+v", result)
	}

	noVerifiedAt := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	noVerifiedAt.VerifiedAt = ""
	chain, pub = p6Chain(t, noVerifiedAt, actorKey)
	if result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys, MaxAttestationAgeSeconds: 300,
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "WA-E002") {
		t.Fatalf("missing verified_at with max-age accepted: %+v", result)
	}
	if result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys, MaxAttestationAgeSeconds: -1,
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "WA-E002") {
		t.Fatalf("negative max-age accepted: %+v", result)
	}
}

// P6-R01 finding 3: production requires a non-empty trust-domain allowlist
// whenever an attestation is bound.
func TestP6ProductionRequiresTrustAllowlistAtStartup(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_allow")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	chain, pub := p6Chain(t, att, actorKey)
	outsideSigner, _ := newSigner(t, "p6_outside")
	external := NewExternalSigner("p6_ext_allow", string(outsideSigner.PublicKeys()[outsideSigner.Kid()]),
		func(b []byte) ([]byte, error) { v, err := outsideSigner.SignRaw(b); return []byte(v), err })

	config := MCPWrapperConfig{
		Chain: chain, Profile: mcpTestProfile(), RootKeyPEM: pub, Signer: external,
		Fleet: "production", ApprovalStoreDir: t.TempDir(), // satisfy CN-E007; targets WA-E003
		Tools: []ToolMapping{{Name: "x", Action: "support.ticket.resolve", System: "zendesk",
			ResourceType: "ticket", Stage: StageSideEffect}},
	}
	if _, err := NewMCPWrapper(config); err == nil || !strings.Contains(err.Error(), "WA-E003") {
		t.Fatalf("production without trust-domain allowlist accepted attestation: %v", err)
	}
	config.TrustDomainAllowlist = []string{"example.trust"}
	if _, err := NewMCPWrapper(config); err != nil {
		t.Fatalf("production with allowlist refused: %v", err)
	}
	config.MaxAttestationAgeSeconds = -5
	if _, err := NewMCPWrapper(config); err == nil || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("negative max_attestation_age_seconds accepted: %v", err)
	}
}

// P6 finding 1 (canon): a pre-P6 attested delegation (no method/verified_at)
// still verifies after a map round trip.
func TestP6LegacyAttestationSignatureStillVerifies(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_legacy")
	actorKey := subPubBytes(t, agentSigner)
	legacy := attest.Attestation{ //nolint:staticcheck // intentionally pre-P6 shape
		SPIFFEID:         "spiffe://example.trust/agent/legacy",
		CredentialDigest: attest.CredentialDigest(actorKey),
		TrustDomain:      "example.trust",
		ValidUntil:       time.Now().Add(time.Hour).UTC().Format(timeLayout),
		Evidence:         "static test attestor",
	}
	chain, pub := p6Chain(t, legacy, actorKey)
	data, err := CanonicalJSON(chain[0].ToMap())
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := DelegationFromMap(AsMap(value))
	if err != nil {
		t.Fatal(err)
	}
	if rebuilt.Attestation == nil || rebuilt.Attestation.Method != "" || rebuilt.Attestation.VerifiedAt != "" {
		t.Fatalf("legacy attestation round-trip changed shape: %+v", rebuilt.Attestation)
	}
	if result := Validate([]Delegation{rebuilt}, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: rebuilt.SignerKeys,
	}); result.Outcome != "valid" {
		t.Fatalf("legacy attested delegation no longer verifies: %+v", result)
	}
	if _, fields := rebuilt.ToMap()["attestation"].(map[string]any)["method"]; fields {
		t.Fatal("legacy attestation gained a method key on the wire")
	}
}

// P6-R02 (adversarial finding 5): an attested intermediate hop binds its own
// actor key; a wrong credential on the intermediate is denied even if the
// leaf is attested correctly.
func TestP6IntermediateHopAttestationBindsActorKey(t *testing.T) {
	issuer, issuerPub := newSigner(t, "p6_multi_issuer")
	agent1Signer, _ := newSigner(t, "p6_multi_agent1")
	agent2Signer, _ := newSigner(t, "p6_multi_agent2")
	agent1Key := subPubBytes(t, agent1Signer)
	agent2Key := subPubBytes(t, agent2Signer)

	badAtt := p6Attestation(t, "spire", "example.trust", subPubBytes(t, agent2Signer), time.Hour)
	badAtt.SPIFFEID = "spiffe://example.trust/agent/p6"
	defer func() { _ = badAtt }()
	hop1, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent1",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: issuer, NoPQ: true, ActorPublicPEM: agent1Key,
			Attestor: staticAttestor{attestation: badAtt},
		})
	if err != nil {
		t.Fatal(err)
	}
	hop2, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent2",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: agent1Signer, NoPQ: true, Parent: &hop1, ActorPublicPEM: agent2Key,
			Attestor: staticAttestor{attestation: p6AttestationFor(t, "spire", agent2Key)},
		})
	if err != nil {
		t.Fatal(err)
	}
	result := Validate([]Delegation{hop1, hop2}, testAction(), ExampleProfile(), issuerPub, ValidationOptions{
		PublicKeys: hop2.SignerKeys,
	})
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "credential digest") {
		t.Fatalf("intermediate hop with wrong attestation credential accepted: %+v", result)
	}
}

func p6AttestationFor(t *testing.T, method string, actorKey []byte) attest.Attestation {
	t.Helper()
	return p6Attestation(t, method, "example.trust", actorKey, time.Hour)
}

// P6-R05 (adversarial findings 6+7): the wrapper registry is the shipped
// binding path, evicts expired entries, and is safe under concurrency.
func TestP6BindAttestationConcurrentAndEviction(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	now := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			id := "dlg_a"
			if n%2 == 1 {
				id = "dlg_b"
			}
			errs <- wrapper.bindAttestation("digest-x", "nonce-1", id, now.Add(time.Hour))
		}(i)
	}
	wg.Wait()
	close(errs)
	replays := 0
	for err := range errs {
		if err != nil {
			replays++
		}
	}
	if replays == 0 {
		t.Fatal("concurrent cross-delegation attestation binding never replay-denied")
	}
	// Expired bindings are evicted: after expiry the same digest+nonce may
	// bind to a new delegation.
	if err := wrapper.bindAttestation("digest-old", "nonce-2", "dlg_old", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := wrapper.bindAttestation("digest-old", "nonce-2", "dlg_new", now.Add(time.Hour)); err != nil {
		t.Fatalf("expired attestation binding was not evicted: %v", err)
	}
}

// P6-R04 loader wiring: trust_domain_allowlist / require_attestation /
// max_attestation_age_seconds round-trip mcp.json -> wrapper -> HandleRPC.
func TestP6LoaderWiresAttestationConfig(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	doc := readMCPJSON(t, out)
	doc["trust_domain_allowlist"] = []any{"other.trust"}
	doc["max_attestation_age_seconds"] = 300
	doc["require_attestation"] = true
	// P8: post-compile edits invalidate the stamped digest pin; an operator
	// re-pins by removing it (integrity predicate then fails closed) or by
	// recompiling. This fixture wires attestation config by hand.
	delete(doc, "config_digest_pin")
	writeMCPJSON(t, out, doc)
	w, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(w.config.TrustDomainAllowlist) != 1 || w.config.TrustDomainAllowlist[0] != "other.trust" ||
		!w.config.RequireAttestation || w.config.MaxAttestationAgeSeconds != 300 {
		t.Fatalf("attestation config not wired: %+v", w.config)
	}
	// The compiled dev attestation (example.trust) is outside the allowlist.
	resp := callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "t1"})
	if AsMap(resp["error"]) == nil {
		t.Fatal("unlisted trust domain allowed via loaded gate")
	}
	if reason := lastReceiptReason(t, w); !strings.Contains(reason, "WA-E003") {
		t.Fatalf("denial does not name WA-E003: %s", reason)
	}
}

// P6-R01/R02 (adversarial confirmation finding 1): production validation
// fails closed when attestation is omitted entirely.
func TestP6ProductionRequiresAttestationAndAllowlist(t *testing.T) {
	chain, pub, _ := buildChain(t, 1, nil)
	if result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		Production: true, PublicKeys: chain[0].SignerKeys,
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "WA-E001") {
		t.Fatalf("production accepted an unattested chain: %+v", result)
	}
	agentSigner, _ := newSigner(t, "p6_agent_prod")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	attested, pub2 := p6Chain(t, att, actorKey)
	if result := Validate(attested, testAction(), ExampleProfile(), pub2, ValidationOptions{
		Production: true, PublicKeys: attested[0].SignerKeys,
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "WA-E003") {
		t.Fatalf("production accepted attested chain with no allowlist: %+v", result)
	}
	if result := Validate(attested, testAction(), ExampleProfile(), pub2, ValidationOptions{
		Production: true, PublicKeys: attested[0].SignerKeys,
		TrustDomainAllowlist: []string{"example.trust"},
	}); result.Outcome != "valid" {
		t.Fatalf("allowlisted production attestation rejected: %+v", result)
	}
}

// P6-R05 (adversarial confirmation finding 2): a denied call does not bind
// any attestation; binding happens only on an otherwise-valid decision.
func TestP6DeniedCallDoesNotBindAttestation(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_poison")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	issuer, issuerPub := newSigner(t, "p6_poison_issuer")
	chainA, _ := p6ChainWithIssuer(t, issuer, att, actorKey)
	chainB, _ := p6ChainWithIssuer(t, issuer, att, actorKey, "u-second")

	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	opts := ValidationOptions{
		AttestationReplay: wrapper.replayAttestation,
		PublicKeys:        chainA[0].SignerKeys,
	}
	// Denied call (permission mismatch) must not bind chain A's attestation.
	deniedAction := testAction()
	deniedAction["action"] = "no.such.action"
	deniedAction["system"] = "no-such-system"
	if result := Validate(chainA, deniedAction, ExampleProfile(), issuerPub, opts); result.Outcome == "valid" {
		t.Fatal("denied-action call unexpectedly valid")
	}
	wrapper.attMu.Lock()
	bound := len(wrapper.attested)
	wrapper.attMu.Unlock()
	if bound != 0 {
		t.Fatalf("denied call bound %d attestations", bound)
	}
	// A valid Act binds chain B's attestation (same digest+nonce as A).
	ledger := &Ledger{}
	actOpts := ActOptions{
		Signer:            wrapper.config.Signer,
		AttestationReplay: wrapper.replayAttestation, AttestationBind: wrapper.bindAttestations,
		AttestationCommit: wrapper.commitAttestations, AttestationRelease: wrapper.releaseAttestations,
	}
	if _, result, err := Act(ledger, chainB, testAction(), ExampleProfile(), issuerPub, actOpts); err != nil || result.Outcome != "valid" {
		t.Fatalf("valid Act rejected: result=%+v err=%v", result, err)
	}
	wrapper.attMu.Lock()
	_, boundB := wrapper.attested[DigestSHA256(mustCanonical(att))+"\x00"+att.Nonce]
	wrapper.attMu.Unlock()
	if !boundB {
		t.Fatal("valid Act did not bind the attestation")
	}
	// Now chain A (same attestation, different delegation) is replay-denied.
	if result := Validate(chainA, testAction(), ExampleProfile(), issuerPub, opts); result.Outcome == "valid" ||
		!strings.Contains(result.Reason, "WA-E004") {
		t.Fatalf("replayed attestation accepted after valid bind: %+v", result)
	}
}

// P6-R05 (adversarial round-4 finding 1): duplicate attestations inside one
// presented chain are replay-denied during validation, before any binding.
func TestP6IntraChainDuplicateAttestationDenied(t *testing.T) {
	issuer, issuerPub := newSigner(t, "p6_dup_issuer")
	agent1Signer, _ := newSigner(t, "p6_dup_agent1")
	agent2Signer, _ := newSigner(t, "p6_dup_agent2")
	shared := p6Attestation(t, "spire", "example.trust", subPubBytes(t, agent1Signer), time.Hour)
	shared.Nonce = "shared-nonce"

	hop1, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent1",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: issuer, NoPQ: true, ActorPublicPEM: subPubBytes(t, agent1Signer),
			Attestor: staticAttestor{attestation: shared},
		})
	if err != nil {
		t.Fatal(err)
	}
	// Hop 2 reuses the identical attestation (same digest+nonce) under a
	// different delegation id. Its credential digest still matches hop 1's
	// actor key only if hop 2 also pins agent1's key; pin agent1's key so
	// the binding checks pass and only replay can deny.
	hop2, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent2",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: agent1Signer, NoPQ: true, Parent: &hop1,
			ActorPublicPEM: subPubBytes(t, agent1Signer),
			Attestor:       staticAttestor{attestation: shared},
		})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	opts := ValidationOptions{AttestationReplay: func(digest, nonce, delegationID string, _ time.Time, commit bool) error {
		key := digest + "\x00" + nonce
		if prior, ok := seen[key]; ok && prior != delegationID {
			return errAttestationReplay
		}
		if commit {
			seen[key] = delegationID
		}
		return nil
	}}
	_ = agent2Signer
	result := Validate([]Delegation{hop1, hop2}, testAction(), ExampleProfile(), issuerPub, opts)
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "WA-E004") {
		t.Fatalf("intra-chain duplicate attestation accepted: %+v", result)
	}
	if len(seen) != 0 {
		t.Fatalf("denied intra-chain duplicate bound %d attestations", len(seen))
	}
}

// P6-R02 (adversarial round-4 finding 4): a legacy attestation whose digest
// was computed over a non-canonical PEM encoding is denied (must re-issue).
func TestP6NonCanonicalLegacyDigestDenied(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_noncanon")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	// Legacy raw digest over a whitespace-variant PEM of the same key.
	variant := "leading comment\n" + string(actorKey)
	att.CredentialDigest = attest.CredentialDigest([]byte(variant))
	chain, pub := p6Chain(t, att, actorKey)
	result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys,
	})
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "credential digest") {
		t.Fatalf("non-canonical legacy digest accepted: %+v", result)
	}
	// The canonical digest over the same variant passes (canonicalization).
	att.CredentialDigest = func() string {
		d, err := attest.CanonicalCredentialDigest([]byte(variant))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}()
	chain, pub = p6Chain(t, att, actorKey)
	if result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys,
	}); result.Outcome != "valid" {
		t.Fatalf("canonical digest over variant PEM rejected: %+v", result)
	}
}

// P6-R05 (adversarial round-4 finding 1): Act with only AttestationBind (no
// replay check) still refuses an intra-chain duplicate and records nothing.
func TestP6ActBindOnlyRefusesIntraChainDuplicate(t *testing.T) {
	issuer, issuerPub := newSigner(t, "p6_dup_act")
	agent1Signer, _ := newSigner(t, "p6_dup_act_a1")
	shared := p6Attestation(t, "spire", "example.trust", subPubBytes(t, agent1Signer), time.Hour)
	shared.Nonce = "shared-nonce-act"

	hop1, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent1",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: issuer, NoPQ: true, ActorPublicPEM: subPubBytes(t, agent1Signer),
			Attestor: staticAttestor{attestation: shared},
		})
	if err != nil {
		t.Fatal(err)
	}
	hop2, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent2",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: agent1Signer, NoPQ: true, Parent: &hop1,
			ActorPublicPEM: subPubBytes(t, agent1Signer),
			Attestor:       staticAttestor{attestation: shared},
		})
	if err != nil {
		t.Fatal(err)
	}
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	ledger := &Ledger{}
	_, result, err := Act(ledger, []Delegation{hop1, hop2}, testAction(), ExampleProfile(), issuerPub, ActOptions{
		Signer: wrapper.config.Signer, AttestationBind: wrapper.bindAttestations,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome == "valid" || !strings.Contains(result.Reason, "WA-E004") {
		t.Fatalf("Act bind-only accepted intra-chain duplicate: %+v", result)
	}
	wrapper.attMu.Lock()
	bound := len(wrapper.attested)
	wrapper.attMu.Unlock()
	if bound != 0 {
		t.Fatalf("refused Act bound %d attestations", bound)
	}
}

// P6-R02 (adversarial round-4 finding 3): a delegation signed over the
// pre-P6 map-form body (attestation without method/verified_at/nonce keys)
// still verifies through the current map round trip.
func TestP6PreP6MapSignedDelegationStillVerifies(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_prep6")
	actorKey := subPubBytes(t, agentSigner)
	legacy := attest.Attestation{
		SPIFFEID:         "spiffe://example.trust/agent/prep6",
		CredentialDigest: attest.CredentialDigest(actorKey),
		TrustDomain:      "example.trust",
		ValidUntil:       time.Now().Add(time.Hour).UTC().Format(timeLayout),
		Evidence:         "static test attestor",
	}
	chain, pub := p6Chain(t, legacy, actorKey)
	wire := chain[0].ToMap()
	if attMap, ok := wire["attestation"].(map[string]any); ok {
		for _, key := range []string{"method", "verified_at", "nonce"} {
			if _, present := attMap[key]; present {
				t.Fatalf("legacy attestation wire form gained %q: %v", key, attMap)
			}
		}
	}
	// The signature was minted over the pre-P6-shaped body (CreateDelegation
	// signs the attestation struct; omitempty canonicalization omits the new
	// empty fields), so the map round trip below verifies those exact bytes.
	rebuilt, err := DelegationFromMap(wire)
	if err != nil {
		t.Fatal(err)
	}
	if result := Validate([]Delegation{rebuilt}, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: rebuilt.SignerKeys,
	}); result.Outcome != "valid" {
		t.Fatalf("pre-P6 map-form delegation no longer verifies: %+v", result)
	}
}

// P6-R02/R05 (adversarial final P3s): the DevAttestor error path and the
// batch seen-map are pinned by direct unit tests.
func TestP6DevAttestorRejectsNonPEMKey(t *testing.T) {
	if _, err := (attest.DevAttestor{SPIFFEID: "spiffe://example.trust/agent/bad", PublicKey: []byte("not a pem")}).Attest(); err == nil {
		t.Fatal("DevAttestor accepted a non-PEM public key")
	}
}

func TestP6BindAttestationsRejectsIntraBatchDuplicate(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	expires := time.Now().Add(time.Hour)
	// Intra-batch duplicate: same digest+nonce under two delegation IDs.
	// Nothing may be recorded.
	err := wrapper.bindAttestations([]AttestationBinding{
		{Digest: "digest-batch", Nonce: "n1", DelegationID: "dlg_one", ExpiresAt: expires},
		{Digest: "digest-batch", Nonce: "n1", DelegationID: "dlg_two", ExpiresAt: expires},
	})
	if !errors.Is(err, errAttestationReplay) {
		t.Fatalf("intra-batch duplicate error = %v, want replay", err)
	}
	wrapper.attMu.Lock()
	bound := len(wrapper.attested)
	wrapper.attMu.Unlock()
	if bound != 0 {
		t.Fatalf("rejected batch recorded %d bindings", bound)
	}
	// A consistent batch records every entry.
	if err := wrapper.bindAttestations([]AttestationBinding{
		{Digest: "digest-a", Nonce: "n1", DelegationID: "dlg_one", ExpiresAt: expires},
		{Digest: "digest-b", Nonce: "n2", DelegationID: "dlg_one", ExpiresAt: expires},
	}); err != nil {
		t.Fatalf("valid batch refused: %v", err)
	}
}

// P6-R06: the binary-reachable software attestor signs evidence the gate
// verifies against configured attestor keys; tampering or a wrong key denies.
func TestP6SoftwareAttestationEndToEnd(t *testing.T) {
	attestorSigner, attestorPub := newSigner(t, "p6_sw_attestor")
	agentSigner, _ := newSigner(t, "p6_sw_agent")
	actorKey := subPubBytes(t, agentSigner)
	attestor := SoftwareAttestor{
		SPIFFEID: "spiffe://example.trust/agent/sw", TrustDomain: "example.trust",
		ActorPublicPEM: actorKey, Nonce: "nonce-sw-1", Signer: attestorSigner,
		ValidFor: time.Hour,
	}
	att, err := attestor.Attest()
	if err != nil {
		t.Fatal(err)
	}
	if att.Method != "sw-attest" || att.Nonce != "nonce-sw-1" {
		t.Fatalf("software attestation = %+v", att)
	}
	chain, pub := p6Chain(t, att, actorKey)
	keys := map[string]string{attestorSigner.Kid(): string(attestorPub)}
	if result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys, AttestorKeys: keys,
	}); result.Outcome != "valid" {
		t.Fatalf("software-attested chain rejected: %+v", result)
	}
	// Without configured attestor keys the evidence cannot be verified.
	if result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys,
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "attestor keys") {
		t.Fatalf("sw-attest without attestor keys accepted: %+v", result)
	}
	// Tampered evidence (different statement) fails signature/field checks.
	tampered := att
	tampered.Evidence = strings.Replace(att.Evidence, "example.trust", "evil.trust", 1)
	chain, pub = p6Chain(t, tampered, actorKey)
	if result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys, AttestorKeys: keys,
	}); result.Outcome == "valid" {
		t.Fatalf("tampered sw-attest evidence accepted: %+v", result)
	}
}

// P6-R06/R01: `agentid attest issue` + `compile --attestation-file` produce a
// compiled delegation the loaded gate accepts under attestor_keys.
func TestP6CLIAttestIssueAndCompileAttestationFile(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	dir := t.TempDir()
	attestorPriv, attestorPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	attestorKeyPath := filepath.Join(dir, "attestor.pem")
	if err := os.WriteFile(attestorKeyPath, attestorPriv, 0o600); err != nil {
		t.Fatal(err)
	}
	// The compiled delegation actor key is the dev signer key in the out dir;
	// issue the attestation against signer.pem/root.pem after a first compile.
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	out := filepath.Join(dir, "out")
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("first compile exit %d stderr=%s", code, errOut)
	}
	attestationPath := filepath.Join(dir, "attestation.json")
	stdout, stderr, code := runCLI(t, "attest", "issue",
		"--key", attestorKeyPath, "--kid", "sw-attestor",
		"--spiffe-id", "spiffe://example.trust/agent/support-refund-agent",
		"--trust-domain", "example.trust",
		"--actor-key", filepath.Join(out, "root.pem"),
		"--nonce", "cli-nonce-1", "--out", attestationPath)
	if code != 0 {
		t.Fatalf("attest issue exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	// Recompile into the same directory so the dev signer key (root.pem, the
	// attested actor key) is reused.
	out2 := out
	if stdout, stderr, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--out", out2, "--attestation-file", attestationPath); code != 0 {
		t.Fatalf("compile with attestation exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	// SPIFFE ID in the compiled delegation must equal the attested ID:
	// compile overrides actor.spiffe_id from the attestation.
	keysPath := filepath.Join(dir, "attestor-keys.json")
	keysDoc, _ := json.Marshal(map[string]string{"sw-attestor": string(attestorPub)})
	if err := os.WriteFile(keysPath, keysDoc, 0o644); err != nil {
		t.Fatal(err)
	}
	doc := readMCPJSON(t, out2)
	doc["attestor_keys"] = keysPath
	doc["trust_domain_allowlist"] = []any{"example.trust"}
	delete(doc, "config_digest_pin") // P8: post-compile wiring invalidates the stamp (see above)
	writeMCPJSON(t, out2, doc)
	w, err := LoadMCPWrapper(filepath.Join(out2, "mcp.json"))
	if err != nil {
		t.Fatalf("load compiled attested config: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out2, "status.token")); err != nil {
		t.Fatal(err)
	}
	if resp := callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "t1"}); AsMap(resp["error"]) != nil {
		t.Fatalf("compiled sw-attested call denied: %v", resp["error"])
	}
}

// P6-R05: committed bindings persist across wrapper restarts via the
// bindings file; a signing failure releases the reservation.
func TestP6BindingsPersistAcrossRestartAndReleaseOnSignFailure(t *testing.T) {
	dir := t.TempDir()
	bindingsFile := filepath.Join(dir, "bindings.jsonl")
	agentSigner, _ := newSigner(t, "p6_agent_persist")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	att.Nonce = "persist-nonce"
	issuer, issuerPub := newSigner(t, "p6_persist_issuer")
	chainA, _ := p6ChainWithIssuer(t, issuer, att, actorKey)
	chainB, _ := p6ChainWithIssuer(t, issuer, att, actorKey, "u-second")

	mkWrapper := func() *MCPWrapper {
		cfg, _ := p4cWriteConfig(t)
		cfg.Chain = chainA
		cfg.RootKeyPEM = issuerPub
		cfg.AttestationBindingsFile = bindingsFile
		cfg.TrustDomainAllowlist = []string{"example.trust"}
		w, err := NewMCPWrapper(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	w1 := mkWrapper()
	ledger := &Ledger{}
	if _, result, err := Act(ledger, chainA, testAction(), ExampleProfile(), issuerPub, ActOptions{
		Signer: w1.config.Signer, AttestationReplay: w1.replayAttestation,
		AttestationBind: w1.bindAttestations, AttestationCommit: w1.commitAttestations,
		AttestationRelease: w1.releaseAttestations, TrustDomainAllowlist: []string{"example.trust"},
	}); err != nil || result.Outcome != "valid" {
		t.Fatalf("first Act rejected: result=%+v err=%v", result, err)
	}
	// Restart: a fresh wrapper over the same bindings file rejects chain B.
	w2 := mkWrapper()
	if result := Validate(chainB, testAction(), ExampleProfile(), issuerPub, ValidationOptions{
		PublicKeys: chainB[0].SignerKeys, AttestationReplay: w2.replayAttestation,
		TrustDomainAllowlist: []string{"example.trust"},
	}); result.Outcome == "valid" || !strings.Contains(result.Reason, "WA-E004") {
		t.Fatalf("replay across restart accepted: %+v", result)
	}

	// Signing failure after reservation releases it: a fresh wrapper over a
	// clean bindings file, Act with a failing signer, then bind succeeds.
	bindings2 := filepath.Join(dir, "bindings2.jsonl")
	cfg, _ := p4cWriteConfig(t)
	cfg.Chain = chainA
	cfg.RootKeyPEM = issuerPub
	cfg.AttestationBindingsFile = bindings2
	cfg.TrustDomainAllowlist = []string{"example.trust"}
	w3, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	failOpts := ActOptions{
		Signer:            p4bFailSigner{w3.config.Signer},
		AttestationReplay: w3.replayAttestation, AttestationBind: w3.bindAttestations,
		AttestationCommit: w3.commitAttestations, AttestationRelease: w3.releaseAttestations,
		TrustDomainAllowlist: []string{"example.trust"},
	}
	if _, _, err := Act(&Ledger{}, chainA, testAction(), ExampleProfile(), issuerPub, failOpts); err == nil {
		t.Fatal("Act with failing signer unexpectedly succeeded")
	}
	w3.attMu.Lock()
	pending, committed := len(w3.attPending), len(w3.attested)
	w3.attMu.Unlock()
	if pending != 0 || committed != 0 {
		t.Fatalf("signing failure left bindings behind: pending=%d committed=%d", pending, committed)
	}
}

// P6-R02 (adversarial round-4 finding 2): a legacy digest over the raw DER
// encoding of the pinned key is accepted; a different key's DER is denied.
func TestP6RawDERLegacyDigestAccepted(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_der")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	parsed, err := ParsePublicPEM(actorKey)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509MarshalPKIXForTest(parsed)
	if err != nil {
		t.Fatal(err)
	}
	att.CredentialDigest = attest.CredentialDigest(der)
	chain, pub := p6Chain(t, att, actorKey)
	if result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys,
	}); result.Outcome != "valid" {
		t.Fatalf("raw-DER legacy digest for the pinned key rejected: %+v", result)
	}
	otherSigner, _ := newSigner(t, "p6_agent_der_other")
	otherDER, err := x509MarshalPKIXForTest(p6MustPubKey(t, otherSigner))
	if err != nil {
		t.Fatal(err)
	}
	att.CredentialDigest = attest.CredentialDigest(otherDER)
	chain, pub = p6Chain(t, att, actorKey)
	if result := Validate(chain, testAction(), ExampleProfile(), pub, ValidationOptions{
		PublicKeys: chain[0].SignerKeys,
	}); result.Outcome == "valid" {
		t.Fatalf("raw-DER digest for a different key accepted: %+v", result)
	}
}

func x509MarshalPKIXForTest(key any) ([]byte, error) {
	return x509.MarshalPKIXPublicKey(key)
}

func p6MustPubKey(t *testing.T, signer Signer) any {
	t.Helper()
	pemStr, err := signer.PublicKey(signer.Kid())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParsePublicPEM([]byte(pemStr))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// P6-R05 (adversarial round-4 findings 3+5): a corrupt bindings file fails
// startup; repeated same-delegation commits do not grow the file.
func TestP6CorruptBindingsFileFailsStartupAndDedup(t *testing.T) {
	dir := t.TempDir()
	mkCfg := func(path string) MCPWrapperConfig {
		cfg, _ := p4cWriteConfig(t)
		cfg.AttestationBindingsFile = path
		return cfg
	}
	for name, content := range map[string]string{
		"bad json":       "{broken\n",
		"missing fields": "{}\n",
		"bad expiry":     "{\"digest\":\"d\",\"delegation_id\":\"x\",\"expires_at\":\"soon\"}\n",
		"torn last line": "{\"digest\":\"d\",\"delegation_id\":\"x\",\"expires_at\":\"2999-01-01T00:00:00Z\"}\n{\"digest\":\"d2\"",
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".jsonl")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewMCPWrapper(mkCfg(path)); err == nil {
			t.Errorf("%s: corrupt bindings file accepted at startup", name)
		}
	}

	// Dedup: committing the same binding twice appends one line.
	path := filepath.Join(dir, "bindings.jsonl")
	w, err := NewMCPWrapper(mkCfg(path))
	if err != nil {
		t.Fatal(err)
	}
	binding := AttestationBinding{
		Digest: "digest-dedup", Nonce: "n-dedup", DelegationID: "dlg_1",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	for i := 0; i < 2; i++ {
		if err := w.bindAttestations([]AttestationBinding{binding}); err != nil {
			t.Fatal(err)
		}
		if err := w.commitAttestations([]AttestationBinding{binding}); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(strings.TrimSpace(string(data)), "\n") + 1; lines != 1 {
		t.Fatalf("bindings file lines = %d want 1: %s", lines, data)
	}
}

type p6FailWriter struct {
	buf        []byte
	writeErr   error
	syncErr    error
	closeErr   error
	truncated  bool
	syncsAfter int
}

func (f *p6FailWriter) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	f.buf = append(f.buf, p...)
	return len(p), nil
}
func (f *p6FailWriter) Sync() error {
	if f.syncErr != nil {
		return f.syncErr
	}
	f.syncsAfter++
	return nil
}
func (f *p6FailWriter) Truncate(size int64) error {
	f.truncated = true
	if int(size) < len(f.buf) {
		f.buf = f.buf[:size]
	}
	return nil
}
func (f *p6FailWriter) Close() error { return f.closeErr }

// P6-R05 (adversarial round-6 finding 2): a failed batch append truncates
// back to the pre-append size; a Close error after a successful Sync is
// ignored (the batch is durable).
func TestP6WriteAttestationBatchFailureTruncates(t *testing.T) {
	orig := []byte("existing\n")
	writeFail := &p6FailWriter{buf: append([]byte{}, orig...), writeErr: errors.New("write failed")}
	if err := writeAttestationBatch(writeFail, []byte("new-line\n"), int64(len(orig))); err == nil {
		t.Fatal("write failure unexpectedly succeeded")
	}
	if !writeFail.truncated || string(writeFail.buf) != string(orig) {
		t.Fatalf("write failure did not restore original content: %q truncated=%v", writeFail.buf, writeFail.truncated)
	}
	syncFail := &p6FailWriter{buf: append([]byte{}, orig...), syncErr: errors.New("sync failed")}
	if err := writeAttestationBatch(syncFail, []byte("new-line\n"), int64(len(orig))); err == nil {
		t.Fatal("sync failure unexpectedly succeeded")
	}
	if !syncFail.truncated || string(syncFail.buf) != string(orig) {
		t.Fatalf("sync failure did not restore original content: %q truncated=%v", syncFail.buf, syncFail.truncated)
	}
	closeFail := &p6FailWriter{buf: append([]byte{}, orig...), closeErr: errors.New("close failed")}
	if err := writeAttestationBatch(closeFail, []byte("new-line\n"), int64(len(orig))); err != nil {
		t.Fatalf("close error after successful sync returned: %v", err)
	}
	if string(closeFail.buf) != "existing\nnew-line\n" {
		t.Fatalf("close-error batch not durable: %q", closeFail.buf)
	}
	if closeFail.truncated {
		t.Fatal("successful batch was truncated on close error")
	}
}

// P6-R05 (adversarial round-6 finding 3): startup compaction rewrites the
// bindings file with live entries only and preserves replay denial.
func TestP6BindingsCompactionOnStartup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bindings.jsonl")
	now := time.Now().UTC()
	live := map[string]any{
		"digest": "digest-live", "nonce": "n1", "delegation_id": "dlg_live",
		"expires_at": now.Add(time.Hour).Format(time.RFC3339),
	}
	expired := map[string]any{
		"digest": "digest-old", "nonce": "n2", "delegation_id": "dlg_old",
		"expires_at": now.Add(-time.Hour).Format(time.RFC3339),
	}
	var content bytes.Buffer
	for _, entry := range []map[string]any{live, expired, live} {
		line, _ := json.Marshal(entry)
		content.Write(append(line, '\n'))
	}
	if err := os.WriteFile(path, content.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := p4cWriteConfig(t)
	cfg.AttestationBindingsFile = path
	w, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Count(strings.TrimSpace(string(data)), "\n") + 1
	if lines != 1 || !strings.Contains(string(data), "digest-live") {
		t.Fatalf("compacted bindings file = %q, want single live entry", data)
	}
	if err := w.replayAttestation("digest-live", "n1", "dlg_other", now.Add(time.Hour), false); !errors.Is(err, errAttestationReplay) {
		t.Fatalf("live binding lost in compaction: %v", err)
	}
}

// P6-R05 (adversarial round-6 finding 2, append leg): a ledger append failure
// after commit burns the binding fail-closed and mints no receipt.
func TestP6AppendFailureAfterCommitBurnsBinding(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_burn")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	chain, pub := p6Chain(t, att, actorKey)
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)

	ledger := &Ledger{SinkDir: filepath.Join(t.TempDir(), "sink-as-file")}
	if err := os.WriteFile(ledger.SinkDir, []byte("not a dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := Act(ledger, chain, testAction(), ExampleProfile(), pub, ActOptions{
		Signer:            wrapper.config.Signer,
		AttestationReplay: wrapper.replayAttestation, AttestationBind: wrapper.bindAttestations,
		AttestationCommit: wrapper.commitAttestations, AttestationRelease: wrapper.releaseAttestations,
	})
	if err == nil {
		t.Fatal("Act with failing ledger sink unexpectedly succeeded")
	}
	if len(ledger.Receipts) != 0 {
		t.Fatalf("append failure left %d receipts", len(ledger.Receipts))
	}
	digest := DigestSHA256(mustCanonical(att))
	wrapper.attMu.Lock()
	_, committed := wrapper.attested[attBindingKey(digest, att.Nonce)]
	pending := len(wrapper.attPending)
	wrapper.attMu.Unlock()
	if !committed {
		t.Fatal("append failure did not leave the committed (burned) binding")
	}
	if pending != 0 {
		t.Fatalf("append failure left %d pending bindings", pending)
	}
}

// P6-R05 (adversarial round-6 finding 2): a PQ-deferred commit failure
// removes the queued PQ leg so a later drain cannot attest a missing receipt.
func TestP6PQCommitFailureRemovesQueuedLeg(t *testing.T) {
	agentSigner, _ := newSigner(t, "p6_agent_pq")
	actorKey := subPubBytes(t, agentSigner)
	att := p6Attestation(t, "spire", "example.trust", actorKey, time.Hour)
	chain, pub := p6Chain(t, att, actorKey)
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	profile := mcpTestProfile()
	profile.PQSign = true
	queueDir := t.TempDir()
	_, _, err := Act(&Ledger{}, chain, testAction(), profile, pub, ActOptions{
		Signer: wrapper.config.Signer, PQAsync: true, PQQueueDir: queueDir,
		AttestationBind: func([]AttestationBinding) error { return nil },
		AttestationCommit: func([]AttestationBinding) error {
			return errors.New("commit failed")
		},
		AttestationRelease: func([]AttestationBinding) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "commit attestation binding") {
		t.Fatalf("commit failure error = %v", err)
	}
	entries, err := os.ReadDir(queueDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			t.Fatalf("queued PQ leg for missing receipt remains: %s", entry.Name())
		}
	}
}

// P6-R05 (adversarial round-6 finding 3): a partial write followed by a
// truncate restores the original file content byte-for-byte.
func TestP6WriteAttestationBatchPartialWriteTruncates(t *testing.T) {
	orig := []byte("existing\n")
	w := &p6PartialWriter{buf: append([]byte{}, orig...)}
	if err := writeAttestationBatch(w, []byte("new-line-partial"), int64(len(orig))); err == nil {
		t.Fatal("partial write unexpectedly succeeded")
	}
	if !w.truncated || string(w.buf) != string(orig) {
		t.Fatalf("partial write not rolled back: %q truncated=%v", w.buf, w.truncated)
	}
}

type p6PartialWriter struct {
	buf       []byte
	truncated bool
}

func (w *p6PartialWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p[:len(p)/2]...)
	return 0, errors.New("partial write failed")
}
func (w *p6PartialWriter) Sync() error { return nil }
func (w *p6PartialWriter) Truncate(size int64) error {
	w.truncated = true
	if int(size) < len(w.buf) {
		w.buf = w.buf[:size]
	}
	return nil
}
func (w *p6PartialWriter) Close() error { return nil }
