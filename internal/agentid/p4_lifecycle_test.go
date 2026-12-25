package agentid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// P4-A (P4-R01): a delegation cannot be issued without a structural expiry.
// Empty, unparseable and zero-value expiries are all missing, never epoch.
func TestCreateDelegationRejectsMissingExpiry(t *testing.T) {
	signer, _ := newSigner(t, "p4_expiry_issuer")
	subject := map[string]any{"type": "human", "id": "usr_p4"}
	for _, expiry := range []string{"", "not-a-time", "0001-01-01T00:00:00Z", "2030-01-01T00:00:00"} {
		if _, err := CreateDelegation(nil, subject, "agent_p4", testConstraints(), expiry,
			DelegationOptions{Signer: signer, NoPQ: true}); err == nil {
			t.Errorf("CreateDelegation with expires_at=%q succeeded, want rejection", expiry)
		}
	}
	if _, err := CreateDelegation(nil, subject, "agent_p4", testConstraints(), "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: signer, NoPQ: true}); err != nil {
		t.Fatalf("structurally expiring delegation refused: %v", err)
	}
}

// P4-A (P4-R01): a delegation loaded from a map without expiry (or with a
// zero-value expiry, or an attestation without valid_until) is rejected at load.
func TestDelegationFromMapRejectsMissingExpiry(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{
			"id": "dlg_x", "chain_depth": 1, "issued_at": "2030-01-01T00:00:00Z",
			"expires_at": "2031-01-01T00:00:00Z",
		}
	}
	if _, err := DelegationFromMap(base()); err != nil {
		t.Fatalf("expiring delegation refused at load: %v", err)
	}
	missing := base()
	delete(missing, "expires_at")
	if _, err := DelegationFromMap(missing); err == nil {
		t.Fatal("delegation without expires_at admitted at load")
	}
	zero := base()
	zero["expires_at"] = "0001-01-01T00:00:00Z"
	if _, err := DelegationFromMap(zero); err == nil {
		t.Fatal("delegation with zero-value expiry admitted at load")
	}
	garbage := base()
	garbage["expires_at"] = "soon"
	if _, err := DelegationFromMap(garbage); err == nil {
		t.Fatal("delegation with unparseable expiry admitted at load")
	}
	noAttestationExpiry := base()
	noAttestationExpiry["attestation"] = map[string]any{"spiffe_id": "spiffe://x/agent"}
	if _, err := DelegationFromMap(noAttestationExpiry); err == nil {
		t.Fatal("delegation whose attestation has no valid_until admitted at load")
	}
}

// P4-A (P4-R01/R04): status tokens carry a structural expiry and a version;
// building one without either is rejected, and verifying a correctly signed
// token that omits exp is rejected (never treated as never-expiring).
func TestStatusTokenRequiresExpiryAndVersion(t *testing.T) {
	signer, _ := newSigner(t, "p4_status")
	now := int(time.Now().Unix())
	if _, err := buildStatusTokenV(t, signer, []int{StatusValid}, now, 0, 300, 1); err == nil {
		t.Fatal("status token built without expiry (exp=0)")
	}
	if _, err := buildStatusTokenV(t, signer, []int{StatusValid}, now, now+600, 300, 0); err == nil {
		t.Fatal("status token built without a version (version=0)")
	}
	// Hand-built, correctly signed, but exp absent.
	encoded, err := EncodeStatusList([]int{StatusValid}, 2)
	if err != nil {
		t.Fatal(err)
	}
	headerJSON, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "statuslist+jwt", "kid": signer.Kid()})
	payloadJSON, _ := json.Marshal(map[string]any{
		"sub": "https://example.invalid/status", "iat": now, "ttl": 300,
		"status_list": encoded, "status_count": 1, "version": 1,
	})
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig, err := signer.SignRaw([]byte(signingInput))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyStatusToken(signingInput+"."+sig, signer.PublicKeys(), now, 300); err == nil {
		t.Fatal("signed status token without exp accepted")
	}
}

// P4-A (P4-R01): persisted leases without a structural expiry are rejected at
// load, not admitted and merely found expired at use.
func TestBrokerLoadRejectsLeaseWithoutExpiry(t *testing.T) {
	dir := t.TempDir()
	doc := `{"leases":[{"ID":"lease_x","System":"meta-ads","Action":"ad.credit.purchase","CredentialEnv":"P4_LEASE_SECRET"}],"revoked_systems":[]}`
	if err := os.WriteFile(filepath.Join(dir, "leases.json"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("P4_LEASE_SECRET", "s3cr3t")
	broker := NewLeaseBrokerWithDir(dir, nil)
	if got := broker.Leases(); len(got) != 0 {
		t.Fatalf("expiry-less persisted lease admitted at load: %+v", got)
	}
}

// P4-A (P4-R01): an approval workflow refuses to approve an expired (or
// expiry-less) request instead of issuing an approval over it.
func TestApprovalReviewRejectsExpiredRequest(t *testing.T) {
	signer, _ := newSigner(t, "p4_reviewer")
	wf := NewApprovalWorkflow()
	req, err := wf.Request("support.ticket.resolve", "zendesk", "dlg_1", "digest", "consent", "review")
	if err != nil {
		t.Fatal(err)
	}
	// Requests are returned as copies (P7 dedup safety); expire the stored one.
	wf.requests[req.ID].ExpiresAt = "2020-01-01T00:00:00Z"
	if _, err := wf.Review(req.ID, true, signer, "late"); err == nil {
		t.Fatal("expired approval request approved at issue")
	}
	fresh, err := wf.Request("support.ticket.resolve", "zendesk", "dlg_1", "digest", "consent", "review")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Review(fresh.ID, true, signer, "ok"); err != nil {
		t.Fatalf("live approval request refused: %v", err)
	}
}

// P4-A (P4-R09): status unavailable denies write/spend but a pure read (stage
// read, no spend, exact grant still required downstream) proceeds under the
// mandate's read policy. A revoked status is not "unavailable": it denies
// reads too. A read-labelled spend does not qualify.
func TestStatusUnavailableReadPolicy(t *testing.T) {
	chain, rootPub, _ := buildChain(t, 1, func(i int) DelegationOptions {
		idx := i
		return DelegationOptions{StatusIdx: &idx}
	})
	unavailable := func(string, int) (int, error) { return 0, errors.New("status endpoint unreachable") }
	revoked := func(string, int) (int, error) { return StatusRevoked, nil }

	readAction := testAction()
	readAction["stage"] = StageRead
	if result := Validate(chain, readAction, ExampleProfile(), rootPub,
		ValidationOptions{StatusLookup: unavailable}); result.Outcome != "valid" {
		t.Fatalf("pure read under explicit grant denied on unavailable status: %s", result.Reason)
	}
	if result := Validate(chain, readAction, ExampleProfile(), rootPub,
		ValidationOptions{}); result.Outcome != "valid" {
		t.Fatalf("pure read denied with no status lookup at all: %s", result.Reason)
	}
	if result := Validate(chain, readAction, ExampleProfile(), rootPub,
		ValidationOptions{StatusLookup: revoked}); result.Outcome == "valid" ||
		!strings.Contains(result.Reason, ChainErrRevoked) {
		t.Fatalf("read under revoked status allowed: %+v", result)
	}
	writeAction := testAction()
	writeAction["stage"] = StageSideEffect
	if result := Validate(chain, writeAction, ExampleProfile(), rootPub,
		ValidationOptions{StatusLookup: unavailable}); result.Outcome == "valid" ||
		!strings.Contains(result.Reason, ChainErrStatusUnavailable) {
		t.Fatalf("write under unavailable status allowed: %+v", result)
	}
	spendRead := testAction()
	spendRead["stage"] = StageRead
	spendRead["amount"] = 100
	spendRead["currency"] = "USD"
	if result := Validate(chain, spendRead, ExampleProfile(), rootPub,
		ValidationOptions{StatusLookup: unavailable}); result.Outcome == "valid" {
		t.Fatal("read-labelled spend proceeded on unavailable status")
	}
}

// p4StatusWrapper builds a two-hop wrapper (root idx 0, leaf idx 1) behind a
// counting downstream, with an initial status token supplied by the caller.
func p4StatusWrapper(t *testing.T, token string, signer Signer, rootPub []byte,
	rootSigner, leafSigner Signer) (*MCPWrapper, *int64) {
	t.Helper()
	return p4StatusWrapperWithProfile(t, token, signer, rootPub, rootSigner, leafSigner, mcpTestProfile())
}

func p4StatusWrapperWithProfile(t *testing.T, token string, signer Signer, rootPub []byte,
	rootSigner, leafSigner Signer, profile Profile) (*MCPWrapper, *int64) {
	t.Helper()
	t.Setenv("P4_STATUS_SECRET", "p4-secret")
	var hits int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)
	subject := map[string]any{"type": "human", "id": "usr_p4"}
	constraints := map[string]any{"permissions": []any{map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads"}}}
	idx0, idx1 := 0, 1
	root, err := CreateDelegation(nil, subject, "root-agent", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: rootSigner, NoPQ: true, StatusIdx: &idx0,
			ActorPublicPEM: leafPubBytes(t, leafSigner)})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := CreateDelegation(nil, subject, "leaf-agent", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: leafSigner, NoPQ: true, Parent: &root, StatusIdx: &idx1})
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
			ResourceType: "ad_credit_account", ResourceIDField: "account",
			AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, DownstreamURL: downstream.URL,
			DownstreamMethod: "POST", CredentialEnv: "P4_STATUS_SECRET",
		}},
		Chain: []Delegation{root, leaf}, Profile: profile, RootKeyPEM: rootPub,
		Signer: leafSigner, StatusToken: token, StatusKeys: signer.PublicKeys(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return wrapper, &hits
}

func leafPubBytes(t *testing.T, s Signer) []byte {
	t.Helper()
	pem, err := s.PublicKey(s.Kid())
	if err != nil {
		t.Fatal(err)
	}
	return []byte(pem)
}

func p4Call(wrapper *MCPWrapper) map[string]any {
	return wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit",
			"arguments": map[string]any{"amount": 100, "currency": "USD", "account": "a"}},
	})
}

func lastReceiptReason(t *testing.T, wrapper *MCPWrapper) string {
	t.Helper()
	if len(wrapper.ledger.Receipts) == 0 {
		t.Fatal("no receipt minted")
	}
	return stringField(wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1].Decision, "reason")
}

// P4-A (P4-R02/R04): revoking the leaf mid-session stops the NEXT call with a
// receipt naming the hop; a rolled-back (older-version) status list then
// cannot resurrect it; an equal-version refresh with identical content is
// accepted, and equal-version different content is rejected.
func TestP4RevokedLeafStopsNextCallAndRollbackRejected(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4_status_signer")
	rootSigner, rootPub := newSigner(t, "p4_root")
	leafSigner, _ := newSigner(t, "p4_leaf")
	now := int(time.Now().Unix())
	tokenV1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wrapper, hits := p4StatusWrapper(t, tokenV1, statusSigner, rootPub, rootSigner, leafSigner)

	if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("live chain denied: %v", resp["error"])
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("hits=%d want 1", hits)
	}
	tokenV2 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusRevoked}, now, 2)
	if err := wrapper.RefreshStatus(tokenV2, statusSigner.PublicKeys(), 60); err != nil {
		t.Fatalf("v2 revocation refresh refused: %v", err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("revoked leaf allowed the next call")
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatal("revoked call reached downstream")
	}
	if reason := lastReceiptReason(t, wrapper); !strings.Contains(reason, ChainErrRevoked) ||
		!strings.Contains(reason, "hop 2") {
		t.Fatalf("receipt does not name the revoked hop: %s", reason)
	}
	// Rollback: a fresh-looking v1 list saying valid must be rejected and the
	// revocation kept (LC-E003).
	rollback := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	if err := wrapper.RefreshStatus(rollback, statusSigner.PublicKeys(), 60); err == nil ||
		!strings.Contains(err.Error(), "LC-E003") {
		t.Fatalf("rolled-back status list accepted: %v", err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("rollback resurrected revoked authority")
	}
	// Equal version, identical content (re-issued later): accepted refresh.
	refresh := mustStatusToken(t, statusSigner, []int{StatusValid, StatusRevoked}, now+1, 2)
	if err := wrapper.RefreshStatus(refresh, statusSigner.PublicKeys(), 60); err != nil {
		t.Fatalf("equal-version identical-content refresh refused: %v", err)
	}
	// Equal version, different content: content is pinned, reject.
	forged := mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked}, now+1, 2)
	if err := wrapper.RefreshStatus(forged, statusSigner.PublicKeys(), 60); err == nil ||
		!strings.Contains(err.Error(), "LC-E003") {
		t.Fatalf("same-version different-content list accepted: %v", err)
	}
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("forged same-version list changed the decision")
	}
}

// P4-A (P4-R02/R09): a status token fresh at load but stale at the next call
// denies that call with a receipt naming the stale status (LC-E002/AT-E009).
func TestP4StaleStatusStopsNextCall(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4_stale_signer")
	rootSigner, rootPub := newSigner(t, "p4_stale_root")
	leafSigner, _ := newSigner(t, "p4_stale_leaf")
	now := int(time.Now().Unix())
	token, err := buildStatusTokenV(t, statusSigner, []int{StatusValid, StatusValid}, now, now+1, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Zero declared skew: the example profile's 30s skew would (correctly)
	// widen exp, so this fixture declares none.
	profile := mcpTestProfile()
	profile.MaxClockSkew = 0
	wrapper, hits := p4StatusWrapperWithProfile(t, token, statusSigner, rootPub, rootSigner, leafSigner, profile)
	if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("fresh status denied: %v", resp["error"])
	}
	// 2.2s: past exp=iat+1 at any sub-second alignment (unix-second floor).
	time.Sleep(2200 * time.Millisecond)
	if resp := p4Call(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("stale status allowed the next call")
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatal("stale-status call reached downstream")
	}
	if reason := lastReceiptReason(t, wrapper); !strings.Contains(reason, ChainErrStatusUnavailable) {
		t.Fatalf("receipt does not name unavailable/stale status: %s", reason)
	}
}

// P4-A (P4-R03): the effective revocation bound is bundle TTL + status
// max-age + clock skew, tunable through the existing profile/bundle fields.
func TestP4RevocationBound(t *testing.T) {
	profile := ExampleProfile() // max_status_age 60, max_clock_skew 30
	if got, want := revocationBound(time.Hour, profile), time.Hour+90*time.Second; got != want {
		t.Fatalf("bound = %v want %v", got, want)
	}
	profile.MaxStatusAge, profile.MaxClockSkew = 300, 60
	// P4-C (F10): no bundle TTL means no finite bound can be claimed; 0 is the
	// unbounded/undeclared sentinel rather than an advisory finite sum.
	if got := revocationBound(0, profile); got != 0 {
		t.Fatalf("bound without bundle TTL = %v want 0 (unbounded sentinel)", got)
	}
}

// P4-A (P4-R03): a status token issued slightly ahead of the gate clock is
// accepted live only inside the declared clock skew.
func TestP4StatusSkewBound(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4_skew_signer")
	rootSigner, rootPub := newSigner(t, "p4_skew_root")
	leafSigner, _ := newSigner(t, "p4_skew_leaf")
	now := int(time.Now().Unix())
	token, err := buildStatusTokenV(t, statusSigner, []int{StatusValid, StatusValid}, now+20, now+600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	wrapper, _ := p4StatusWrapper(t, token, statusSigner, rootPub, rootSigner, leafSigner)
	if got := wrapper.RevocationBound(); got != 0 {
		t.Fatalf("wrapper revocation bound = %v, want 0 (no bundle TTL declared, unbounded sentinel)", got)
	}
	// ExampleProfile skew is 30s: the 20s-future token loads and serves.
	if resp := p4Call(wrapper); AsMap(resp["error"]) != nil {
		t.Fatalf("within-skew future status denied: %v", resp["error"])
	}
	zeroSkew := mcpTestProfile()
	zeroSkew.MaxClockSkew = 0
	// P4-D: a stale/future-dated startup token does not prevent the gate from
	// loading, but every status-dependent consequential call fails closed.
	cfg := wrapperConfigForSkewTest(t, token, statusSigner, rootPub, rootSigner, leafSigner, zeroSkew)
	zeroWrapper, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatalf("unusable startup status token prevented load: %v", err)
	}
	if resp := p4Call(zeroWrapper); AsMap(resp["error"]) == nil {
		t.Fatal("future-dated status token accepted with zero clock skew")
	}
	if reason := lastReceiptReason(t, zeroWrapper); !strings.Contains(reason, ChainErrStatusUnavailable) {
		t.Fatalf("future-dated status denial does not name %s: %s", ChainErrStatusUnavailable, reason)
	}
}

// buildStatusTokenV is the versioned builder used by the P4 tests.
func buildStatusTokenV(t *testing.T, signer Signer, statuses []int, iat, exp, ttl int, version uint64) (string, error) {
	t.Helper()
	return BuildStatusToken("https://example.invalid/status", statuses, signer, iat, exp, ttl, version)
}

func mustStatusToken(t *testing.T, signer Signer, statuses []int, now int, version uint64) string {
	t.Helper()
	token, err := buildStatusTokenV(t, signer, statuses, now, now+600, 300, version)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func wrapperConfigForSkewTest(t *testing.T, token string, statusSigner Signer, rootPub []byte,
	rootSigner, leafSigner Signer, profile Profile) MCPWrapperConfig {
	t.Helper()
	// Reuse the two-hop chain construction from p4StatusWrapper but return the
	// config so a zero-skew profile can be loaded against the same chain.
	subject := map[string]any{"type": "human", "id": "usr_p4"}
	constraints := map[string]any{"permissions": []any{map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads"}}}
	idx0, idx1 := 0, 1
	root, err := CreateDelegation(nil, subject, "root-agent", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: rootSigner, NoPQ: true, StatusIdx: &idx0,
			ActorPublicPEM: leafPubBytes(t, leafSigner)})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := CreateDelegation(nil, subject, "leaf-agent", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: leafSigner, NoPQ: true, Parent: &root, StatusIdx: &idx1})
	if err != nil {
		t.Fatal(err)
	}
	return MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
			ResourceType: "ad_credit_account", ResourceIDField: "account",
			AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, CredentialEnv: "P4_STATUS_SECRET",
		}},
		Chain: []Delegation{root, leaf}, Profile: profile, RootKeyPEM: rootPub,
		Signer: leafSigner, StatusToken: token, StatusKeys: statusSigner.PublicKeys(),
	}
}
