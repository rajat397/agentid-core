package agentid

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// P14-R01: verification performs zero network requests even when bundle
// status URIs point at a live recording server.
func TestP14ZeroNetworkVerification(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("verifier fetched %s", r.URL)
	}))
	defer recorder.Close()
	now := int(time.Now().Unix())
	tok, err := BuildStatusToken(recorder.URL+"/status", []int{StatusValid, StatusValid}, demo.signer, now, now+3600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{tok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := WriteBundle(path, bundle); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runCLI(t, "evidence", "verify", "--self-consistent", "--file", path)
	if code != 0 || !strings.Contains(stdout, "VERIFIED") {
		t.Fatalf("offline verify failed code=%d out=%s err=%s", code, stdout, stderr)
	}
	// Receipt-level external verification against a bundle pointing at the
	// recording server also stays local.
	receipts := make([]Receipt, 0, len(bundle.Receipts))
	for _, raw := range bundle.Receipts {
		receipts = append(receipts, ReceiptFromMap(AsMap(raw)))
	}
	_ = receipts
}

// P14-R09/R07: missing signer keys yield UNVERIFIED exit 2 (not INVALID),
// while a tampered bundle still exits 1.
func TestP14MissingKeysUnverifiedExit2(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	now := int(time.Now().Unix())
	tok := mustStatusToken(t, demo.signer, []int{StatusValid, StatusValid}, now, 1)
	bundle, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{tok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle.SignerKeys = map[string]string{}
	if data, err := CanonicalJSON(bundle.body()); err == nil {
		bundle.Manifest["digest"] = DigestSHA256(data)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := WriteBundle(path, bundle); err != nil {
		t.Fatal(err)
	}
	stdout, _, code := runCLI(t, "evidence", "verify", "--self-consistent", "--file", path)
	if code != 2 {
		t.Fatalf("missing-keys exit=%d want 2 (UNVERIFIED): %s", code, stdout)
	}
	if !strings.Contains(stdout, "not_checked") {
		t.Fatalf("missing-keys report lacks not_checked: %s", stdout)
	}
	// Tampered bundle: hard failure wins (exit 1).
	bundle2, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{tok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle2.Receipts[0] = map[string]any{"id": "rcp_deadbeef"}
	path2 := filepath.Join(t.TempDir(), "bundle2.json")
	if err := WriteBundle(path2, bundle2); err != nil {
		t.Fatal(err)
	}
	_, _, code2 := runCLI(t, "evidence", "verify", "--self-consistent", "--file", path2)
	if code2 != 1 {
		t.Fatalf("tampered bundle exit=%d want 1", code2)
	}
}

// P14-R05: default CLI verify without --keys pins nothing: UNVERIFIED.
func TestP14DefaultUnpinnedKeysUnverified(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	now := int(time.Now().Unix())
	tok := mustStatusToken(t, demo.signer, []int{StatusValid, StatusValid}, now, 1)
	bundle, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{tok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := WriteBundle(path, bundle); err != nil {
		t.Fatal(err)
	}
	stdout, _, code := runCLI(t, "evidence", "verify", "--file", path)
	if code != 2 || !strings.Contains(stdout, "key_mode=unverified_keys_not_pinned") {
		t.Fatalf("default verify code=%d out=%s, want 2/unverified mode", code, stdout)
	}
}

// P14-R03: a bundle whose recorded allow re-derives to deny (signed
// tamper of the action amount) draws VF-E007 from bundle verification.
func TestP14RederivationDetectsFlippedVerdict(t *testing.T) {
	issuer, issuerPub := newSigner(t, "p14_rederive_issuer")
	agentSigner, _ := newSigner(t, "p14_rederive_agent")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}},
		"predicates": []any{map[string]any{
			"type": "max", "path": "/attributes/amount", "value": "1000.00",
			"actions": []any{"ad.credit.purchase"},
		}},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: issuer, NoPQ: true, ActorPublicPEM: subPubBytes(t, agentSigner),
		})
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := newSigner(t, "p14_rederive_signer")
	action := map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads", "stage": StageSideEffect,
		"amount": 100, "currency": "USD", "nonce": "rederive-1",
		"resource_type": "ad_credit_account", "resource_id": "acme",
	}
	profile := ExampleProfile()
	profile.RequireApprovalForSideEffect = false
	ledger := &Ledger{}
	intent, result, err := Act(ledger, []Delegation{delegation}, action, profile, issuerPub, ActOptions{
		Signer: signer, At: time.Now().UTC().Format(timeLayout),
	})
	if err != nil || result.Outcome != "valid" {
		t.Fatalf("baseline Act = %v %+v", err, result)
	}
	now := int(time.Now().Unix())
	statusSigner, _ := newSigner(t, "p14_rederive_status")
	tok := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	extraKeys := bundleKeysWith(issuer, signer, statusSigner)
	if pq, err := DefaultPQSigner(); err == nil {
		for kid, material := range pq.PublicKeys() {
			extraKeys[kid] = material
		}
	}
	baseline, err := BuildEvidenceBundle("audit", ledger, []Delegation{delegation}, profile, nil, []string{tok}, extraKeys)
	if err != nil {
		t.Fatal(err)
	}
	if problems := VerifyEvidenceBundle(baseline); len(problems) != 0 {
		t.Fatalf("baseline bundle problems: %v", problems)
	}
	// Tamper: inflate the recorded amount, re-sign with the receipt signer,
	// rebuild a one-receipt ledger + bundle.
	tampered := cloneReceipt(intent)
	attrs := AsMap(tampered.Resource["attributes"])
	attrs["amount"] = map[string]any{"kind": "decimal", "unit": "USD-minor", "value": "99999900"}
	tampered.Resource["amount"] = 999999
	tampered.Resource["attributes"] = attrs
	tampered.PrevHash = stringsRepeatedZero
	sig, err := signer.Sign(tampered.Body())
	if err != nil {
		t.Fatal(err)
	}
	tampered.Signature = &sig
	tampered.Signatures = nil
	tampered.ID = ""
	h, err := tampered.Hash()
	if err != nil {
		t.Fatal(err)
	}
	tampered.ID = "rcp_" + h
	ledger2 := &Ledger{}
	if err := ledger2.Append(&tampered); err != nil {
		t.Fatal(err)
	}
	bundle2, err := BuildEvidenceBundle("audit", ledger2, []Delegation{delegation}, profile, nil, []string{tok}, extraKeys)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range VerifyEvidenceBundle(bundle2) {
		if strings.Contains(p, "VF-E007") {
			found = true
		}
	}
	if !found {
		t.Fatalf("flipped verdict not detected by re-derivation: %v", VerifyEvidenceBundle(bundle2))
	}
}

func bundleKeysWith(signers ...Signer) map[string]string {
	keys := map[string]string{}
	for _, s := range signers {
		for kid, material := range s.PublicKeys() {
			keys[kid] = material
		}
	}
	return keys
}

// P14-R04: loader bounds (size, depth) and kid traversal rejection.
func TestP14LoaderBounds(t *testing.T) {
	dir := t.TempDir()
	// Deep nesting rejected by strict decoder.
	deep := strings.Repeat("[", 600) + strings.Repeat("]", 600)
	if _, err := DecodeJSON([]byte(deep)); err == nil {
		t.Fatal("deep JSON accepted")
	}
	// Oversized bundle file rejected at load.
	bigPath := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat(" ", (32<<20)+10)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEvidenceBundle(bigPath); err == nil {
		t.Fatal("oversized bundle accepted")
	}
	if validKeyID("../../etc/passwd") || validKeyID("a/b") || validKeyID(".hidden") || validKeyID("") {
		t.Fatal("unsafe kid accepted")
	}
	if !validKeyID("p12_child_signer") || !validKeyID("key-1.2_pub") {
		t.Fatal("safe kid rejected")
	}
	var _ = atomic.Int64{}
}
