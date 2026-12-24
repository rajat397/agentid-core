package agentid

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func p4cTrustedKeys(signers ...Signer) map[string]string {
	out := map[string]string{}
	for _, s := range signers {
		for k, v := range s.PublicKeys() {
			out[k] = v
		}
	}
	return out
}

// P4-C (adversarial P0): a break-glass grant's signatures are re-verified at
// consumption against pinned keys. A hand-edited persisted grant (extended
// expiry, removed signatures) or corrupt/unreadable state fails closed (no
// grant, LC-E005 error) and never silently activates authority.
func TestP4CBreakGlassConsumptionReverifiesPersistedGrant(t *testing.T) {
	s1, _ := newSigner(t, "p4c_bg1")
	s2, _ := newSigner(t, "p4c_bg2")
	dir := t.TempDir()
	store := NewBreakGlassStore(dir, p4cTrustedKeys(s1, s2))
	future := time.Now().Add(time.Hour)
	req, err := store.Request("bg-tamper", "system:meta-ads", "oncall", "incident", p4bPrincipal("req"), future)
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
	if _, err := store.Grant("bg-tamper", []BreakGlassSignature{sig1, sig2}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Activate("bg-tamper"); err != nil {
		t.Fatal(err)
	}
	g, err := store.ActiveFor("ad.credit.purchase", "meta-ads", nil, "")
	if err != nil || g == nil {
		t.Fatalf("expected active grant, got g=%+v err=%v", g, err)
	}

	path := filepath.Join(dir, "break-glass.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Extended expiry in persisted file must not be accepted (signature covers
	// expires_at). Mutate the existing JSON value (no duplicate key, so this
	// exercises signature verification, not the duplicate-key parser).
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	grants := doc["grants"].([]any)
	originalGrant := grants[0].(map[string]any)
	originalExpiry := originalGrant["expires_at"]
	originalGrant["expires_at"] = "2099-01-01T00:00:00Z"
	tampered, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if string(tampered) == string(raw) {
		t.Fatal("test setup: could not tamper expires_at in persisted grant")
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if g, err := store.ActiveFor("ad.credit.purchase", "meta-ads", nil, ""); err == nil || g != nil {
		t.Fatalf("tampered extended-expiry grant accepted: g=%+v err=%v", g, err)
	}

	// A flipped signature byte must also fail closed.
	originalGrant["expires_at"] = originalExpiry
	doc2 := map[string]any{"grants": []any{originalGrant}}
	rawDoc2, err := json.Marshal(doc2)
	if err != nil {
		t.Fatal(err)
	}
	var doc3 map[string]any
	if err := json.Unmarshal(rawDoc2, &doc3); err != nil {
		t.Fatal(err)
	}
	g0 := doc3["grants"].([]any)[0].(map[string]any)
	sigs := g0["signatures"].([]any)
	sig0 := sigs[0].(map[string]any)
	sigMap := sig0["signature"].(map[string]any)
	val := sigMap["value"].(string)
	der, err := base64.RawURLEncoding.DecodeString(val)
	if err != nil || len(der) == 0 {
		t.Fatalf("test setup: cannot decode break-glass signature: %v", err)
	}
	tamperedDER := append([]byte{}, der...)
	tamperedDER[len(tamperedDER)-1] ^= 0x01
	if bytes.Equal(tamperedDER, der) {
		t.Fatal("test setup: decoded signature was not altered")
	}
	sigMap["value"] = base64.RawURLEncoding.EncodeToString(tamperedDER)
	tamperedSig, err := json.Marshal(doc3)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, tamperedSig, 0o600); err != nil {
		t.Fatal(err)
	}
	if g, err := store.ActiveFor("ad.credit.purchase", "meta-ads", nil, ""); err == nil || g != nil {
		t.Fatalf("tampered-signature grant accepted: g=%+v err=%v", g, err)
	}

	// Restored valid file works again.
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if g, err := store.ActiveFor("ad.credit.purchase", "meta-ads", nil, ""); err != nil || g == nil {
		t.Fatalf("restored grant rejected: g=%+v err=%v", g, err)
	}

	// Removed signatures must fail closed (valid JSON, signed body otherwise intact).
	var docNoSigs map[string]any
	if err := json.Unmarshal(raw, &docNoSigs); err != nil {
		t.Fatal(err)
	}
	docNoSigs["grants"].([]any)[0].(map[string]any)["signatures"] = []any{}
	noSigs, err := json.Marshal(docNoSigs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, noSigs, 0o600); err != nil {
		t.Fatal(err)
	}
	if g, err := store.ActiveFor("ad.credit.purchase", "meta-ads", nil, ""); err == nil || g != nil {
		t.Fatalf("unsigned persisted grant accepted: g=%+v err=%v", g, err)
	}

	// Corrupt file must fail closed and drop stale in-memory grant.
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if g, err := store.ActiveFor("ad.credit.purchase", "meta-ads", nil, ""); err != nil || g == nil {
		t.Fatalf("restored grant rejected: g=%+v err=%v", g, err)
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if g, err := store.ActiveFor("ad.credit.purchase", "meta-ads", nil, ""); err == nil || g != nil {
		t.Fatalf("corrupt break-glass file kept stale grant: g=%+v err=%v", g, err)
	}
}

// P4-C (adversarial P1/F2+F3): granting/consumption requires pinned trusted
// keys and distinctness binds to authenticated Signature.Kid/public key, not
// spoofable outer Kid/Identity.
func TestP4CBreakGlassGrantRequiresPinnedKeysAndRealDistinctness(t *testing.T) {
	s1, _ := newSigner(t, "p4c_bg_spoof1")
	s2, _ := newSigner(t, "p4c_bg_spoof2")
	future := time.Now().Add(time.Hour)

	// No pinned keys: enabling grant must fail closed.
	unpinned := NewBreakGlassStore("", nil)
	req, err := unpinned.Request("bg-nopin", "system:meta-ads", "oncall", "incident", p4bPrincipal("req"), future)
	if err != nil {
		t.Fatal(err)
	}
	sig1, _ := BreakGlassSignatureFor(s1, "alice", req)
	sig2, _ := BreakGlassSignatureFor(s2, "bob", req)
	if _, err := unpinned.Grant("bg-nopin", []BreakGlassSignature{sig1, sig2}); err == nil {
		t.Fatal("grant accepted with no pinned trusted keys")
	}

	store := NewBreakGlassStore("", p4cTrustedKeys(s1, s2))
	req2, err := store.Request("bg-spoof", "system:meta-ads", "oncall", "incident", p4bPrincipal("req"), future)
	if err != nil {
		t.Fatal(err)
	}
	real1, _ := BreakGlassSignatureFor(s1, "alice", req2)
	real2sameKey := real1
	real2sameKey.Identity = "bob" // spoof identity but same authenticated key
	real2sameKey.Kid = "fake-kid" // spoof outer kid
	if _, err := store.Grant("bg-spoof", []BreakGlassSignature{real1, real2sameKey}); err == nil {
		t.Fatal("same authenticated key accepted via spoofed outer kid/identity")
	}
	// Outer kid mismatch with authenticated Signature.Kid must fail.
	mismatch := real1
	mismatch.Kid = "other-kid"
	mismatch.Signature = real1.Signature
	if _, err := store.Grant("bg-spoof", []BreakGlassSignature{mismatch, real2sameKey}); err == nil {
		t.Fatal("outer kid mismatch accepted")
	}
	// Legit distinct pinned keys succeed.
	real2, _ := BreakGlassSignatureFor(s2, "bob", req2)
	if _, err := store.Grant("bg-spoof", []BreakGlassSignature{real1, real2}); err != nil {
		t.Fatalf("valid dual pinned grant refused: %v", err)
	}
}

// P4-C (adversarial P1/F2): enabling transitions require pinned trusted keys.
// A forged self-asserted re-enable or recertification must not clear authority.
func TestP4CEnablingTransitionsRequirePinnedKeys(t *testing.T) {
	activator, _ := newSigner(t, "p4c_activator")
	attacker, _ := newSigner(t, "p4c_attacker")
	// Kill-switch: unpinned store cannot re-enable (fail closed).
	ks := NewKillSwitchStore("", nil)
	if _, err := ks.Activate("fleet", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.ReEnable("fleet", p4bPrincipal("bob"), attacker); err == nil {
		t.Fatal("re-enable accepted without pinned trusted keys")
	}
	// Pinned store accepts legitimate distinct pinned re-enabler, rejects forged/self-asserted.
	pinned := NewKillSwitchStore("", p4cTrustedKeys(activator, attacker))
	if _, err := pinned.Activate("fleet", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	// attacker is pinned but is same as "activator identity"? no, different identity bob.
	if _, err := pinned.ReEnable("fleet", p4bPrincipal("bob"), attacker); err != nil {
		t.Fatalf("pinned distinct re-enable refused: %v", err)
	}
	// Forged carried-key record: create a re_enabled record signed by unknown key in an unpinned store load path is irrelevant;
	// but a store with pins must reject re-enable by an unpinned signer.
	unpinnedSigner, _ := newSigner(t, "p4c_unpinned")
	pinned2 := NewKillSwitchStore("", p4cTrustedKeys(activator))
	if _, err := pinned2.Activate("fleet", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	if _, err := pinned2.ReEnable("fleet", p4bPrincipal("bob"), unpinnedSigner); err == nil {
		t.Fatal("re-enable accepted with unpinned signer key")
	}

	// Recertification: recording/verifying requires pinned keys.
	rs := NewRecertStore("", nil)
	if _, err := rs.Record("digest-1", 1, "recertified", p4bPrincipal("carol"), activator, time.Now()); err == nil {
		t.Fatal("recertification record accepted without pinned trusted keys")
	}
	rsPinned := NewRecertStore("", p4cTrustedKeys(activator))
	if _, err := rsPinned.Record("digest-1", 1, "recertified", p4bPrincipal("carol"), activator, time.Now()); err != nil {
		t.Fatalf("pinned recertification record refused: %v", err)
	}
	// Forged carried-key recert record should not clear due when pins are configured.
	forged := NewRecertStore("", p4cTrustedKeys(activator)) // pins expect activator only
	forged.records = []RecertificationRecord{{
		MandateDigest: "digest-1", MandateVersion: 1, Decision: "recertified",
		DecidedBy: p4bPrincipal("mallory"), DecidedAt: time.Now(),
		Signature:    Signature{Alg: "ES256", Kid: attacker.Kid(), Value: "deadbeef"},
		SignerPublic: func() string { p, _ := attacker.PublicKey(attacker.Kid()); return p }(),
	}}
	if _, found, err := forged.LastRecertified("digest-1", 1); err == nil || found {
		t.Fatalf("forged recertification cleared due: found=%v err=%v", found, err)
	}
}
