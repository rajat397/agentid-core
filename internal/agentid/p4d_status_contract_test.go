package agentid

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// handBuiltStatusToken signs an arbitrary status token payload.
func handBuiltStatusToken(t *testing.T, signer Signer, payload map[string]any) string {
	t.Helper()
	headerJSON, err := json.Marshal(map[string]any{"alg": "ES256", "typ": "statuslist+jwt", "kid": signer.Kid()})
	if err != nil {
		t.Fatal(err)
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig, err := signer.SignRaw([]byte(signingInput))
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + sig
}

// P4-D (P4-R04): stateless and archived status verification require the
// monotonic version claim, matching the live consumer.
func TestP4DStatelessVerificationRequiresVersion(t *testing.T) {
	signer, _ := newSigner(t, "p4d_version")
	now := int(time.Now().Unix())
	encoded, err := EncodeStatusList([]int{StatusValid}, 2)
	if err != nil {
		t.Fatal(err)
	}
	token := handBuiltStatusToken(t, signer, map[string]any{
		"sub": "https://example.invalid/status", "iat": now, "exp": now + 600, "ttl": 300,
		"status_list": encoded, "status_count": 1,
	})
	if _, err := VerifyStatusToken(token, signer.PublicKeys(), now, 300); err == nil ||
		!strings.Contains(err.Error(), "version") {
		t.Fatalf("missing version accepted by VerifyStatusToken: %v", err)
	}
	if _, err := VerifyStatusTokenAtIssuedTime(token, signer.PublicKeys(), 300); err == nil ||
		!strings.Contains(err.Error(), "version") {
		t.Fatalf("missing version accepted by VerifyStatusTokenAtIssuedTime: %v", err)
	}
	if _, err := CheckStatusAtIssuedTime(token, 0, signer.PublicKeys(), 300); err == nil {
		t.Fatal("missing version accepted by CheckStatusAtIssuedTime")
	}
	// Control: the same payload with version 1 verifies.
	payloadWithVersion := map[string]any{
		"sub": "https://example.invalid/status", "iat": now, "exp": now + 600, "ttl": 300,
		"status_list": encoded, "status_count": 1, "version": 1,
	}
	good := handBuiltStatusToken(t, signer, payloadWithVersion)
	if _, err := VerifyStatusToken(good, signer.PublicKeys(), now, 300); err != nil {
		t.Fatalf("valid versioned token refused: %v", err)
	}
}

func p4dStatusWrapper(t *testing.T, token string, statusSigner Signer, statusURI string, mutate ...func(*MCPWrapperConfig)) (*MCPWrapper, *int64) {
	t.Helper()
	t.Setenv("P4D_SECRET", "p4d-secret")
	var hits int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)
	rootSigner, rootPub := newSigner(t, "p4d_root")
	leafSigner, _ := newSigner(t, "p4d_leaf")
	constraints := map[string]any{"permissions": []any{map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads"}}}
	idx0, idx1 := 0, 1
	root, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "root", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: rootSigner, NoPQ: true, ActorPublicPEM: leafPubBytes(t, leafSigner), StatusIdx: &idx0, StatusURI: statusURI})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "leaf", constraints, "2030-01-01T00:00:00Z",
		DelegationOptions{Signer: leafSigner, NoPQ: true, Parent: &root, StatusIdx: &idx1, StatusURI: statusURI})
	if err != nil {
		t.Fatal(err)
	}
	config := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
			ResourceType: "ad_credit_account", ResourceIDField: "account",
			AllowedArgs: []string{"amount", "currency"}, Stage: StageSideEffect,
			Provenance: ProvenanceTrusted, DownstreamURL: downstream.URL,
			DownstreamMethod: "POST", CredentialEnv: "P4D_SECRET",
		}},
		Chain: []Delegation{root, leaf}, Profile: mcpTestProfile(), RootKeyPEM: rootPub,
		Signer: leafSigner, StatusToken: token, StatusKeys: statusSigner.PublicKeys(),
		Broker: NewLeaseBroker(envSecretProvider),
	}
	for _, m := range mutate {
		m(&config)
	}
	wrapper, err := NewMCPWrapper(config)
	if err != nil {
		t.Fatal(err)
	}
	return wrapper, &hits
}

func p4dCall(wrapper *MCPWrapper) map[string]any {
	return wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit",
			"arguments": map[string]any{"amount": 100, "currency": "USD", "account": "a"}},
	})
}

// P4-D (P4-R02): a live status token for another URI cannot satisfy a hop
// referencing a different status list URI.
func TestP4DLiveStatusURIMismatchDenies(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4d_uri_status")
	now := int(time.Now().Unix())
	token := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wrapper, hits := p4dStatusWrapper(t, token, statusSigner, "https://other.invalid/status")
	if resp := p4dCall(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("status token for a different URI authorized the call")
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatal("URI-mismatched status call reached downstream")
	}
}

// P4-D (P4-R02 negative control): with the status store disabled (no lookup)
// a consequential call under a hop that references a status list is denied,
// while a pure read follows the explicit read policy.
func TestP4DDisabledStatusStoreDeniesConsequential(t *testing.T) {
	chain, rootPub, _ := buildChain(t, 1, func(i int) DelegationOptions {
		idx := i
		return DelegationOptions{StatusIdx: &idx}
	})
	writeAction := testAction()
	writeAction["stage"] = StageSideEffect
	if result := Validate(chain, writeAction, ExampleProfile(), rootPub, ValidationOptions{}); result.Outcome == "valid" ||
		!strings.Contains(result.Reason, ChainErrStatusUnavailable) {
		t.Fatalf("write with no status lookup allowed: %+v", result)
	}
	readAction := testAction()
	readAction["stage"] = StageRead
	if result := Validate(chain, readAction, ExampleProfile(), rootPub, ValidationOptions{}); result.Outcome != "valid" {
		t.Fatalf("explicit pure read under unavailable status denied: %+v", result)
	}
}

// P4-D (P4-R02/R03): the broker authority path consults the same live status
// contract before issuing or resolving a lease.
func TestP4DBrokerConsultsLiveStatus(t *testing.T) {
	t.Setenv("P4D_BROKER_SECRET", "p4d-broker-secret")
	statusSigner, _ := newSigner(t, "p4d_broker_status")
	now := int(time.Now().Unix())
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wrapper, _ := p4dStatusWrapper(t, v1, statusSigner, "https://example.invalid/status")

	lease, err := wrapper.config.Broker.Issue("meta-ads", "ad.credit.purchase", "P4D_BROKER_SECRET", time.Minute)
	if err != nil {
		t.Fatalf("broker issue under valid status refused: %v", err)
	}
	v2 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusRevoked}, now, 2)
	if err := wrapper.RefreshStatus(v2, statusSigner.PublicKeys(), 300); err != nil {
		t.Fatal(err)
	}
	if _, err := wrapper.config.Broker.Issue("meta-ads", "ad.credit.purchase", "P4D_BROKER_SECRET", time.Minute); err == nil {
		t.Fatal("broker issued a lease after status revocation")
	}
	if _, err := wrapper.config.Broker.SecretFor(lease.ID, "ad.credit.purchase"); err == nil {
		t.Fatal("broker resolved a secret after status revocation")
	}
}

// P4-D (P4-R11): the authenticated HTTP status push endpoint applies the same
// signed/monotonic/bounded contract as pull.
func TestP4DStatusPushHTTP(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4d_push_status")
	now := int(time.Now().Unix())
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wrapper, hits := p4dStatusWrapper(t, v1, statusSigner, "https://example.invalid/status")
	wrapper.SetAuthToken("push-token")
	server := httptest.NewServer(NewMCPHandler(wrapper))
	t.Cleanup(server.Close)

	post := func(token string, auth string, body []byte) (int, map[string]any) {
		t.Helper()
		if body == nil {
			body = []byte(token)
		}
		req, err := http.NewRequest(http.MethodPost, server.URL+"/status/push", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		return resp.StatusCode, doc
	}

	// No auth -> 401.
	if code, _ := post(v1, "", nil); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated push status = %d want 401", code)
	}
	// v2 revokes the leaf: accepted, and the next call is denied.
	v2 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusRevoked}, now, 2)
	if code, doc := post(v2, "Bearer push-token", nil); code != http.StatusOK || doc["accepted"] != true {
		t.Fatalf("push v2 = %d %v", code, doc)
	}
	if resp := p4dCall(wrapper); AsMap(resp["error"]) == nil {
		t.Fatal("pushed revocation did not deny the next call")
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatal("call reached downstream after pushed revocation")
	}
	// Older v1 is refused LC-E003 (monotonic).
	if code, doc := post(v1, "Bearer push-token", nil); code != http.StatusConflict ||
		!strings.Contains(asText(doc["error"]), "LC-E003") {
		t.Fatalf("push rollback = %d %v want 409 LC-E003", code, doc)
	}
	// JSON body form is accepted too; wrong-key v3 is refused.
	forger, _ := newSigner(t, "p4d_push_forger")
	v3 := mustStatusToken(t, forger, []int{StatusValid, StatusValid}, now, 3)
	body, _ := json.Marshal(map[string]any{"token": v3})
	if code, _ := post("", "Bearer push-token", body); code != http.StatusBadRequest {
		t.Fatalf("wrong-key push status = %d want 400", code)
	}
	// Gateway exposes the same push endpoint.
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")
	gwServer := httptest.NewServer(gateway)
	t.Cleanup(gwServer.Close)
	goodV3, _ := BuildStatusToken("https://example.invalid/status", []int{StatusValid, StatusValid}, statusSigner,
		now, now+600, 300, 3)
	body, _ = json.Marshal(map[string]any{"token": goodV3})
	req, _ := http.NewRequest(http.MethodPost, gwServer.URL+"/status/push", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer push-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("gateway push status = %d body=%s", resp.StatusCode, raw)
	}
}

func asText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// P4-D (P4-R02): approval grant consults the same live-status contract before
// approving.
func TestP4DApprovalReviewConsultsLiveStatus(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4d_approval_status")
	now := int(time.Now().Unix())
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wf := NewApprovalWorkflow()
	wrapper, _ := p4dStatusWrapper(t, v1, statusSigner, "https://example.invalid/status",
		func(c *MCPWrapperConfig) { c.ApprovalWorkflow = wf })
	reviewer, _ := newSigner(t, "p4d_reviewer")
	req, err := wf.Request("ad.credit.purchase", "meta-ads", "dlg_1", "digest", "recertification", "review")
	if err != nil {
		t.Fatal(err)
	}
	v2 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusRevoked}, now, 2)
	if err := wrapper.RefreshStatus(v2, statusSigner.PublicKeys(), 300); err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Review(req.ID, true, reviewer, "ok"); err == nil {
		t.Fatal("approval granted after status revocation")
	}
}
