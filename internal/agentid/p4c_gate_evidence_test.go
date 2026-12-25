package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// P4-C (adversarial P2/F7): when a break-glass grant is consumed at the gate,
// the signed receipt records the grant id, scope and role as an obligation so
// the allowance is never silent.
func TestP4CBreakGlassGateRecordsGrantInReceipt(t *testing.T) {
	s1, _ := newSigner(t, "p4c_ev1")
	s2, _ := newSigner(t, "p4c_ev2")
	bg := NewBreakGlassStore("", p4cTrustedKeys(s1, s2))
	grant := p4bGrant(t, bg, "bg-evidence", "system:meta-ads", time.Now().Add(time.Hour), s1, s2)
	if _, err := bg.Activate(grant.ID); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	wrapper, _ := p4bWrapper(t, func(c *MCPWrapperConfig) {
		c.MandateDigest = "digest-bg-ev"
		c.MandateIssuedAt = now.Add(-48 * time.Hour)
		c.RecertifyEvery = time.Hour
		c.Recerts = NewRecertStore("", nil)
		c.BreakGlass = bg
		c.BreakGlassRule = &BreakGlassRule{Role: "oncall", Dual: true, ReviewRequired: true}
	})
	if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("break-glass allowed call failed: %v", resp["error"])
	}
	receipt := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	obligations := receipt.Decision["obligations"]
	raw, err := CanonicalJSON(obligations)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); !containsAll(got, `"type":"break_glass"`, `"grant_id":"bg-evidence"`, `"scope":"system:meta-ads"`) {
		t.Fatalf("receipt does not record break-glass use: %s", got)
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}

func p4cWriteConfig(t *testing.T) (MCPWrapperConfig, *int64) {
	t.Helper()
	t.Setenv("P4C_WRITE_SECRET", "p4c-secret")
	var hits int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)
	subject := map[string]any{"type": "human", "id": "usr_p4c"}
	constraints := map[string]any{"permissions": []any{map[string]any{
		"action": "support.ticket.update", "system": "zendesk"}}}
	rootSigner, rootPub := newSigner(t, "p4c_w_root")
	leafSigner, _ := newSigner(t, "p4c_w_leaf")
	root, err := CreateDelegation(nil, subject, "root-agent", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: rootSigner, NoPQ: true, ActorPublicPEM: leafPubBytes(t, leafSigner)})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := CreateDelegation(nil, subject, "leaf-agent", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: leafSigner, NoPQ: true, Parent: &root})
	if err != nil {
		t.Fatal(err)
	}
	return MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "update_ticket", Action: "support.ticket.update", System: "zendesk",
			ResourceType: "ticket", ResourceIDField: "ticket_id",
			AllowedArgs: []string{"ticket_id"}, Stage: StageWrite,
			Provenance: ProvenanceTrusted, DownstreamURL: downstream.URL,
			DownstreamMethod: "POST", CredentialEnv: "P4C_WRITE_SECRET",
		}},
		Chain: []Delegation{root, leaf}, Profile: mcpTestProfile(), RootKeyPEM: rootPub,
		Signer: leafSigner,
	}, &hits
}

func p4cWriteWrapper(t *testing.T, mutate func(*MCPWrapperConfig)) (*MCPWrapper, *int64) {
	t.Helper()
	config, hits := p4cWriteConfig(t)
	if mutate != nil {
		mutate(&config)
	}
	wrapper, err := NewMCPWrapper(config)
	if err != nil {
		t.Fatal(err)
	}
	return wrapper, hits
}

// P4-C (adversarial P2/F8): recertification gates every mutation stage
// (write and side_effect), not only side_effect; reads stay ungated.
func TestP4CWriteStageRequiresRecert(t *testing.T) {
	now := time.Now().UTC()
	wrapper, hits := p4cWriteWrapper(t, func(c *MCPWrapperConfig) {
		c.MandateDigest = "digest-write"
		c.MandateIssuedAt = now.Add(-48 * time.Hour)
		c.RecertifyEvery = 24 * time.Hour
	})
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "update_ticket",
			"arguments": map[string]any{"ticket_id": "t1"}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatal("write-stage mutation allowed past the recertification window")
	}
	if reason := lastReceiptReason(t, wrapper); !containsAll(reason, "recert_due") {
		t.Fatalf("write-stage denial does not name recert_due: %s", reason)
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatal("write-stage mutation reached downstream past recertification window")
	}
}

// P4-C (adversarial P2/F7): a break-glass grant is bounded and its role must
// match the mandate's break-glass rule before the gate consumes it.
func TestP4CBreakGlassRequestEnforcesMaxTTL(t *testing.T) {
	s1, _ := newSigner(t, "p4c_ttl1")
	s2, _ := newSigner(t, "p4c_ttl2")
	store := NewBreakGlassStore("", p4cTrustedKeys(s1, s2))
	now := time.Now()
	if _, err := store.Request("bg-long", "system:meta-ads", "oncall", "incident", p4bPrincipal("req"),
		now.Add(48*time.Hour)); err == nil || !strings.Contains(err.Error(), "maximum TTL") {
		t.Fatalf("oversized break-glass TTL accepted: %v", err)
	}
	if _, err := store.Request("bg-ok", "system:meta-ads", "oncall", "incident", p4bPrincipal("req"),
		now.Add(time.Hour)); err != nil {
		t.Fatalf("in-bound break-glass TTL refused: %v", err)
	}
}

func TestP4CBreakGlassGateRequiresMatchingRole(t *testing.T) {
	s1, _ := newSigner(t, "p4c_role1")
	s2, _ := newSigner(t, "p4c_role2")
	bg := NewBreakGlassStore("", p4cTrustedKeys(s1, s2))
	future := time.Now().Add(time.Hour)
	req, err := bg.Request("bg-role", "system:meta-ads", "other-role", "incident", p4bPrincipal("req"), future)
	if err != nil {
		t.Fatal(err)
	}
	sig1, _ := BreakGlassSignatureFor(s1, "alice", req)
	sig2, _ := BreakGlassSignatureFor(s2, "bob", req)
	if _, err := bg.Grant("bg-role", []BreakGlassSignature{sig1, sig2}); err != nil {
		t.Fatal(err)
	}
	if _, err := bg.Activate("bg-role"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	wrapper, hits := p4bWrapper(t, func(c *MCPWrapperConfig) {
		c.MandateDigest = "digest-bg-role"
		c.MandateIssuedAt = now.Add(-48 * time.Hour)
		c.RecertifyEvery = time.Hour
		c.Recerts = NewRecertStore("", nil)
		c.BreakGlass = bg
		c.BreakGlassRule = &BreakGlassRule{Role: "oncall", Dual: true, ReviewRequired: true}
	})
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("break-glass grant with wrong role substituted recert re-approval")
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatal("wrong-role break-glass call reached downstream")
	}
}

// P4-C (adversarial P3/F13): kill-switch verification against pinned keys
// rejects a forged re-enable record signed by an unpinned carried key.
func TestP4CKillSwitchPinnedRejectsForgedCarriedKeyRecord(t *testing.T) {
	activator, _ := newSigner(t, "p4c_ks_pin")
	attacker, _ := newSigner(t, "p4c_ks_attacker")
	dir := t.TempDir()
	pinned := NewKillSwitchStore(dir, p4cTrustedKeys(activator))
	if _, err := pinned.Activate("fleet", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	attackerPub, err := attacker.PublicKey(attacker.Kid())
	if err != nil {
		t.Fatal(err)
	}
	rec := KillSwitchRecord{
		Scope: "fleet", State: "re_enabled",
		ActivatedBy: p4bPrincipal("alice"), ActivatedAt: time.Now().UTC(),
		SignerPublic: attackerPub,
	}
	rec.Signature, err = attacker.Sign(rec.body())
	if err != nil {
		t.Fatal(err)
	}
	rec.ReceiptID = killSwitchReceiptID(rec)
	data, err := json.Marshal(killSwitchDoc{Records: []KillSwitchRecord{rec}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kill-switches.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, hit, err := pinned.Check([]string{"agent"}, "digest"); err == nil || hit {
		t.Fatalf("forged carried-key kill-switch record accepted: hit=%v err=%v", hit, err)
	}
}

// P4-C (adversarial P0/F1): corrupt persisted break-glass state makes every
// mutation fail closed instead of overwriting or trusting stale memory.
func TestP4CBreakGlassCorruptStateFailsClosedOnMutation(t *testing.T) {
	s1, _ := newSigner(t, "p4c_corrupt1")
	s2, _ := newSigner(t, "p4c_corrupt2")
	dir := t.TempDir()
	path := filepath.Join(dir, "break-glass.json")
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewBreakGlassStore(dir, p4cTrustedKeys(s1, s2))
	if _, err := store.Request("bg-x", "system:meta-ads", "oncall", "incident", p4bPrincipal("req"),
		time.Now().Add(time.Hour)); err == nil {
		t.Fatal("Request succeeded over corrupt persisted state")
	}
	if _, err := store.Grant("bg-x", nil); err == nil {
		t.Fatal("Grant succeeded over corrupt persisted state")
	}
	if _, err := store.Activate("bg-x"); err == nil {
		t.Fatal("Activate succeeded over corrupt persisted state")
	}
}

// P4-C (adversarial P1/F3): a break-glass signature must name a non-empty identity.
func TestP4CBreakGlassRejectsEmptyIdentity(t *testing.T) {
	s1, _ := newSigner(t, "p4c_empty1")
	s2, _ := newSigner(t, "p4c_empty2")
	store := NewBreakGlassStore("", p4cTrustedKeys(s1, s2))
	grant, err := store.Request("bg-empty", "system:meta-ads", "oncall", "incident", p4bPrincipal("req"),
		time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	sig1, _ := BreakGlassSignatureFor(s1, "", grant)
	sig2, _ := BreakGlassSignatureFor(s2, "bob", grant)
	if _, err := store.Grant("bg-empty", []BreakGlassSignature{sig1, sig2}); err == nil {
		t.Fatal("break-glass grant accepted an empty identity")
	}
}

// P4-C (adversarial review finding 2): trusted-key aliasing (one PEM under two
// kids) and re-enable with the same key material under a new kid are rejected.
func TestP4CLifecycleTrustedKeysRejectDuplicateMaterial(t *testing.T) {
	_, pub := newSigner(t, "p4c_alias")
	dir := t.TempDir()
	path := filepath.Join(dir, "trusted.json")
	doc := map[string]string{"k1": string(pub), "k2": string(pub)}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLifecycleTrustedKeys(path); err == nil {
		t.Fatal("trusted keys aliasing one PEM under two kids accepted")
	}
}

func TestP4CKillSwitchReEnableRejectsSameKeyNewKid(t *testing.T) {
	priv, pubPEM, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	k1, err := NewDevSigner(priv, pubPEM, "kid-one")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := NewDevSigner(priv, pubPEM, "kid-two")
	if err != nil {
		t.Fatal(err)
	}
	trusted := map[string]string{"kid-one": string(pubPEM), "kid-two": string(pubPEM)}
	store := NewKillSwitchStore("", trusted)
	if _, err := store.Activate("fleet", p4bPrincipal("alice"), k1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReEnable("fleet", p4bPrincipal("bob"), k2); err == nil ||
		!strings.Contains(err.Error(), "distinct") {
		t.Fatalf("re-enable accepted same key material under a different kid: %v", err)
	}
}

// P4-C (adversarial review finding 3): a tool mapping with a missing/unknown
// stage is treated as consequential by the recertification gate (fail closed).
func TestP4CMissingStageIsConsequentialAtGate(t *testing.T) {
	now := time.Now().UTC()
	wrapper, hits := p4cWriteWrapper(t, func(c *MCPWrapperConfig) {
		c.Tools[0].Stage = ""
		c.MandateDigest = "digest-missing-stage"
		c.MandateIssuedAt = now.Add(-48 * time.Hour)
		c.RecertifyEvery = 24 * time.Hour
	})
	resp := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "update_ticket",
			"arguments": map[string]any{"ticket_id": "t1"}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatal("tool with missing stage bypassed the recertification gate")
	}
	if reason := lastReceiptReason(t, wrapper); !strings.Contains(reason, "recert_due") {
		t.Fatalf("missing-stage denial does not name recert_due: %s", reason)
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatal("missing-stage tool reached downstream past recertification window")
	}
}

// P4-C (adversarial re-review finding 2): equivalent PEM encodings of the same
// public key are the same key for trusted-key aliasing and break-glass dual
// control.
func TestP4CLifecycleTrustedKeysRejectEquivalentPEMEncodings(t *testing.T) {
	_, pub := newSigner(t, "p4c_pem_alias")
	variant := "leading comment before the block\n" + string(pub) + "\r\ntrailing text\n"
	if variant == string(pub) {
		t.Fatal("test setup: variant is identical")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "trusted.json")
	data, err := json.Marshal(map[string]string{"k1": string(pub), "k2": variant})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLifecycleTrustedKeys(path); err == nil {
		t.Fatal("trusted keys with equivalent PEM encodings accepted")
	}
}

func TestP4CBreakGlassRejectsEquivalentKeyAliases(t *testing.T) {
	priv, pubPEM, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	k1, err := NewDevSigner(priv, pubPEM, "k1")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := NewDevSigner(priv, pubPEM, "k2")
	if err != nil {
		t.Fatal(err)
	}
	trusted := map[string]string{"k1": string(pubPEM), "k2": "comment\n" + string(pubPEM)}
	store := NewBreakGlassStore("", trusted)
	req, err := store.Request("bg-alias", "system:meta-ads", "oncall", "incident", p4bPrincipal("req"), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	sig1, err := BreakGlassSignatureFor(k1, "alice", req)
	if err != nil {
		t.Fatal(err)
	}
	sig2, err := BreakGlassSignatureFor(k2, "bob", req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Grant("bg-alias", []BreakGlassSignature{sig1, sig2}); err == nil ||
		!strings.Contains(err.Error(), "distinct") {
		t.Fatalf("break-glass dual control accepted the same key under two kids/encodings: %v", err)
	}
}

func TestP4CKillSwitchReEnableRejectsSameKeyAfterSignerPublicCleared(t *testing.T) {
	priv, pubPEM, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	k1, err := NewDevSigner(priv, pubPEM, "k1")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := NewDevSigner(priv, pubPEM, "k2")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store := NewKillSwitchStore(dir, map[string]string{
		"k1": string(pubPEM),
		"k2": "comment\n" + string(pubPEM),
	})
	if _, err := store.Activate("fleet", p4bPrincipal("alice"), k1); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "kill-switches.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["records"].([]any)[0].(map[string]any)["signer_public"] = ""
	cleared, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, cleared, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReEnable("fleet", p4bPrincipal("bob"), k2); err == nil ||
		!strings.Contains(err.Error(), "distinct") {
		t.Fatalf("re-enable accepted same key material after signer_public was cleared: %v", err)
	}
}

// P4-C (adversarial re-review finding 3): NewMCPWrapper refuses an empty
// break-glass role instead of treating it as a wildcard.
func TestP4CProgrammaticWrapperRejectsEmptyBreakGlassRole(t *testing.T) {
	cfg, _ := p4cWriteConfig(t)
	cfg.BreakGlassRule = &BreakGlassRule{Role: "", Dual: true, ReviewRequired: true}
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "role") {
		t.Fatalf("NewMCPWrapper accepted empty break_glass.role: %v", err)
	}
}

func TestP4CLifecycleTrustedKeysRejectInvalidAndEmptyEntries(t *testing.T) {
	_, pub := newSigner(t, "p4c_invalid_key")
	dir := t.TempDir()
	cases := map[string]struct {
		doc  map[string]string
		want string
	}{
		"empty-pem": {map[string]string{"k1": ""}, "non-empty key id and public PEM"},
		"empty-kid": {map[string]string{"": string(pub)}, "non-empty key id and public PEM"},
		"bad-pem":   {map[string]string{"k1": "not a pem block"}, "not a valid public key"},
	}
	for name, tc := range cases {
		path := filepath.Join(dir, name+".json")
		data, err := json.Marshal(tc.doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadLifecycleTrustedKeys(path); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err=%v, want containing %q", name, err, tc.want)
		}
	}
}

// P4-C (adversarial confirmation): ActiveForRole skips a role-mismatched active
// grant in favour of a matching active grant regardless of grant ID order.
func TestP4CActiveForRoleFallsThroughToMatchingGrant(t *testing.T) {
	s1, _ := newSigner(t, "p4c_role_ft1")
	s2, _ := newSigner(t, "p4c_role_ft2")
	for _, order := range []struct {
		name, firstID, firstRole, secondID, secondRole, wantID string
	}{
		{"mismatch-first", "a-mismatch", "other-role", "z-match", "oncall", "z-match"},
		{"match-first", "a-match", "oncall", "z-mismatch", "other-role", "a-match"},
	} {
		t.Run(order.name, func(t *testing.T) {
			store := NewBreakGlassStore("", p4cTrustedKeys(s1, s2))
			future := time.Now().Add(time.Hour)
			addActive := func(id, role string) {
				req, err := store.Request(id, "system:meta-ads", role, "incident", p4bPrincipal("req"), future)
				if err != nil {
					t.Fatal(err)
				}
				sig1, err := BreakGlassSignatureFor(s1, "alice", req)
				if err != nil {
					t.Fatal(err)
				}
				sig2, err := BreakGlassSignatureFor(s2, "bob", req)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.Grant(id, []BreakGlassSignature{sig1, sig2}); err != nil {
					t.Fatal(err)
				}
				if _, err := store.Activate(id); err != nil {
					t.Fatal(err)
				}
			}
			addActive(order.firstID, order.firstRole)
			addActive(order.secondID, order.secondRole)
			now := time.Now().UTC()
			wrapper, hits := p4bWrapper(t, func(c *MCPWrapperConfig) {
				c.MandateDigest = "digest-role-ft"
				c.MandateIssuedAt = now.Add(-48 * time.Hour)
				c.RecertifyEvery = time.Hour
				c.Recerts = NewRecertStore("", nil)
				c.BreakGlass = store
				c.BreakGlassRule = &BreakGlassRule{Role: "oncall", Dual: true, ReviewRequired: true}
			})
			if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
				t.Fatalf("matching active grant not used: %v", resp["error"])
			}
			if atomic.LoadInt64(hits) != 1 {
				t.Fatalf("hits=%d want 1", atomic.LoadInt64(hits))
			}
			receipt := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
			raw, err := CanonicalJSON(receipt.Decision["obligations"])
			if err != nil {
				t.Fatal(err)
			}
			if !containsAll(string(raw), `"type":"break_glass"`, `"grant_id":"`+order.wantID+`"`, `"role":"oncall"`) {
				t.Fatalf("receipt obligation does not name the matching grant: %s", raw)
			}
		})
	}
}
