package agentid

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	emptySubPayload := map[string]any{
		"sub": "", "iat": now, "exp": now + 600, "ttl": 300,
		"status_list": encoded, "status_count": 1, "version": 1,
	}
	emptySub := handBuiltStatusToken(t, signer, emptySubPayload)
	if _, err := VerifyStatusToken(emptySub, signer.PublicKeys(), now, 300); err == nil ||
		!strings.Contains(err.Error(), "subject URI") {
		t.Fatalf("VerifyStatusToken accepted empty sub: %v", err)
	}
	if _, err := VerifyStatusTokenAtIssuedTime(emptySub, signer.PublicKeys(), 300); err == nil {
		t.Fatal("VerifyStatusTokenAtIssuedTime accepted empty sub")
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
	if _, err := wrapper.config.Broker.SecretForBinding(lease.ID, lease.Action, LeaseBinding{Kind: "legacy", Value: lease.Action}); err == nil {
		t.Fatal("broker Secret resolved after status revocation")
	}
	if _, err := wrapper.config.Broker.IssueSession("meta-ads", []string{"ad.credit.purchase"},
		"P4D_BROKER_SECRET", time.Minute); err == nil {
		t.Fatal("broker issued a session lease after status revocation")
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
	if code, doc := post(v2, "Bearer push-token", nil); code != http.StatusOK || doc["accepted"] != true ||
		doc["version"] != float64(2) {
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
	// Positive control: approval succeeds under valid status.
	reqOK, err := wf.Request("ad.credit.purchase", "meta-ads", "dlg_1", "digest-ok", "recertification", "review")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Review(reqOK.ID, true, reviewer, "ok"); err != nil {
		t.Fatalf("approval under valid status refused: %v", err)
	}
	v2 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusRevoked}, now, 2)
	if err := wrapper.RefreshStatus(v2, statusSigner.PublicKeys(), 300); err != nil {
		t.Fatal(err)
	}
	req, err := wf.Request("ad.credit.purchase", "meta-ads", "dlg_2", "digest", "recertification", "review")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Review(req.ID, true, reviewer, "ok"); err == nil {
		t.Fatal("approval granted after status revocation")
	}
}

func TestP4DStatusPushHandlerAuth(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4d_pushh_status")
	now := int(time.Now().Unix())
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wrapper, _ := p4dStatusWrapper(t, v1, statusSigner, "https://example.invalid/status")
	handler := StatusPushHandler(wrapper)

	// No auth token configured -> 503 (fail closed).
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/status/push", strings.NewReader(v1)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("StatusPushHandler without auth token = %d want 503", rec.Code)
	}
	wrapper.SetAuthToken("push-token")
	// Wrong bearer -> 401.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/status/push", strings.NewReader(v1))
	req.Header.Set("Authorization", "Bearer wrong")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("StatusPushHandler wrong auth = %d want 401", rec.Code)
	}
	// Correct bearer -> 200.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/status/push", strings.NewReader(v1))
	req.Header.Set("Authorization", "Bearer push-token")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("StatusPushHandler valid auth = %d body=%s want 200", rec.Code, rec.Body.String())
	}
}

func TestP4DGatewayFailsClosedWithoutAuthToken(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4d_gw_status")
	now := int(time.Now().Unix())
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wrapper, _ := p4dStatusWrapper(t, v1, statusSigner, "https://example.invalid/status")
	gateway := NewMCPStreamableHTTPGateway(wrapper, "")

	rec := httptest.NewRecorder()
	gateway.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/status/push", strings.NewReader(v1)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("gateway /status/push without auth token = %d want 503", rec.Code)
	}
	rec = httptest.NewRecorder()
	gateway.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("gateway /mcp without auth token = %d want 503", rec.Code)
	}
	rec = httptest.NewRecorder()
	gateway.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code == http.StatusServiceUnavailable {
		t.Fatal("gateway /healthz requires auth token")
	}
}

func TestP4DLiveStatusRequiresURI(t *testing.T) {
	signer, _ := newSigner(t, "p4d_uri_required")
	now := int(time.Now().Unix())
	if _, err := BuildStatusToken("", []int{StatusValid}, signer, now, now+600, 300, 1); err == nil {
		t.Fatal("BuildStatusToken accepted an empty subject URI")
	}
	encoded, err := EncodeStatusList([]int{StatusValid}, 2)
	if err != nil {
		t.Fatal(err)
	}
	emptySub := handBuiltStatusToken(t, signer, map[string]any{
		"sub": "", "iat": now, "exp": now + 600, "ttl": 300,
		"status_list": encoded, "status_count": 1, "version": 1,
	})
	if _, _, _, err := statusLookupFromToken(emptySub, signer.PublicKeys(), 300, 30); err == nil ||
		!strings.Contains(err.Error(), "subject URI") {
		t.Fatalf("statusLookupFromToken accepted empty sub: %v", err)
	}
	delegation := map[string]any{
		"id": "dlg_x", "chain_depth": 1, "issued_at": "2030-01-01T00:00:00Z",
		"expires_at":  "2031-01-01T00:00:00Z",
		"status_list": map[string]any{"idx": 0},
	}
	if _, err := DelegationFromMap(delegation); err == nil ||
		!strings.Contains(err.Error(), "status_list.uri") {
		t.Fatalf("DelegationFromMap accepted status_list without uri: %v", err)
	}
	delegation["status_list"] = map[string]any{"idx": 0, "uri": "   "}
	if _, err := DelegationFromMap(delegation); err == nil {
		t.Fatal("DelegationFromMap accepted whitespace-only status_list.uri")
	}
	// A directly constructed delegation whose status_list has no idx is
	// rejected by the shared status-reference reader used by the gate and
	// validator.
	if _, _, err := statusRefFromDelegation(Delegation{
		StatusList: map[string]any{"uri": DefaultStatusListURI},
	}); err == nil || !strings.Contains(err.Error(), "status_list.idx") {
		t.Fatalf("statusRefFromDelegation accepted missing idx: %v", err)
	}
}

func TestP4DStatusPushRejectsDuplicateJSONAndOversizeAndMethod(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4d_push_edge")
	now := int(time.Now().Unix())
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wrapper, _ := p4dStatusWrapper(t, v1, statusSigner, "https://example.invalid/status")
	wrapper.SetAuthToken("push-token")
	server := httptest.NewServer(NewMCPHandler(wrapper))
	t.Cleanup(server.Close)

	send := func(method string, body []byte) int {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+"/status/push", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer push-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode
	}

	dup := []byte(`{"token":"` + v1 + `","token":"` + v1 + `"}`)
	if code := send(http.MethodPost, dup); code != http.StatusBadRequest {
		t.Fatalf("duplicate-key push body = %d want 400", code)
	}
	if code := send(http.MethodGet, nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /status/push = %d want 405", code)
	}
	if code := send(http.MethodPost, bytes.Repeat([]byte("a"), maxStatusPushBody+1)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize push body = %d want 413", code)
	}
}

func TestP4DResolveCredentialSurfacesBrokerStatusError(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4d_resolve_status")
	now := int(time.Now().Unix())
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wrapper, hits := p4dStatusWrapper(t, v1, statusSigner, "https://example.invalid/status")
	wrapper.config.Broker.StatusCheck = func() error { return errors.New("broker status blocked") }
	resp := p4dCall(wrapper)
	if AsMap(resp["error"]) == nil {
		t.Fatal("call allowed while broker status check failed")
	}
	if msg := errorText(t, resp); !strings.Contains(msg, "denied_policy_unavailable") {
		t.Fatalf("broker status error not surfaced: %s", msg)
	}
	if atomic.LoadInt64(hits) != 0 {
		t.Fatal("call reached downstream while broker status check failed")
	}
}

func TestP4DEvidenceRejectsVersionlessStatusToken(t *testing.T) {
	tokenSigner, _ := newSigner(t, "p4d_arch_token")
	leafSigner, _ := newSigner(t, "p4d_arch_leaf")
	idx := 0
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{
			Signer: leafSigner, NoPQ: true, StatusIdx: &idx,
			StatusURI: "https://example.invalid/status",
		})
	if err != nil {
		t.Fatal(err)
	}
	ledger := &Ledger{}
	if _, _, err := Act(ledger, []Delegation{delegation}, testAction(), ExampleProfile(),
		leafPubBytes(t, leafSigner), ActOptions{Signer: leafSigner}); err != nil {
		t.Fatal(err)
	}
	now := int(time.Now().Unix())
	encoded, err := EncodeStatusList([]int{StatusValid}, 2)
	if err != nil {
		t.Fatal(err)
	}
	versionless := handBuiltStatusToken(t, tokenSigner, map[string]any{
		"sub": "https://example.invalid/status", "iat": now, "exp": now + 600, "ttl": 300,
		"status_list": encoded, "status_count": 1,
	})
	bundle, err := BuildEvidenceBundle("audit", ledger, []Delegation{delegation}, ExampleProfile(),
		nil, []string{versionless}, tokenSigner.PublicKeys())
	if err != nil {
		t.Fatal(err)
	}
	problems := VerifyEvidenceBundle(bundle)
	joined := strings.Join(problems, "; ")
	if !strings.Contains(joined, "version") {
		t.Fatalf("versionless archived status token not rejected: %v", problems)
	}
}

// P4-D (P4-R02/F4): a compiled mandate attaches a status reference to its
// delegation and writes a working status token, so the normal compiled gate
// actually consults status; a later revocation denies the next call.
func TestP4DCompiledMandateConsultsStatus(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	out := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, out)
	leaf := w.config.Chain[len(w.config.Chain)-1]
	if leaf.StatusList == nil ||
		stringField(leaf.StatusList, "uri") != DefaultStatusListURI {
		t.Fatalf("compiled delegation has no status_list reference: %+v", leaf.StatusList)
	}
	if resp := callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "t1"}); AsMap(resp["error"]) != nil {
		t.Fatalf("compiled gate denied a call under the fresh compiled status token: %v", resp["error"])
	}

	priv, err := os.ReadFile(filepath.Join(out, "signer.pem"))
	if err != nil {
		t.Fatal(err)
	}
	privKey, err := ParsePrivatePEM(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := PublicPEMFromPrivate(privKey)
	if err != nil {
		t.Fatal(err)
	}
	compileSigner, err := NewDevSigner(priv, pubPEM, "dev_signer")
	if err != nil {
		t.Fatal(err)
	}
	now := int(time.Now().Unix())
	revoked, err := BuildStatusToken(DefaultStatusListURI, []int{StatusRevoked, StatusRevoked},
		compileSigner, now, now+600, 300, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.RefreshStatus(revoked, compileSigner.PublicKeys(), 60); err != nil {
		t.Fatalf("refresh compiled status token: %v", err)
	}
	resp := callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "t1"})
	if AsMap(resp["error"]) == nil {
		t.Fatal("revoked compiled status did not deny the next call")
	}
	if reason := lastReceiptReason(t, w); !strings.Contains(reason, ChainErrRevoked) {
		t.Fatalf("revocation denial does not name %s: %s", ChainErrRevoked, reason)
	}
}

// P4-D (adversarial review): NewMCPWrapper preserves a caller-supplied
// StatusCheck instead of overwriting it.
func TestP4DNewMCPWrapperPreservesCallerStatusCheck(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4d_preserve_status")
	now := int(time.Now().Unix())
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wantErr := errors.New("caller-supplied status check")
	wantApprovalErr := errors.New("caller-supplied approval status check")
	wf := NewApprovalWorkflow()
	wrapper, _ := p4dStatusWrapper(t, v1, statusSigner, "https://example.invalid/status",
		func(c *MCPWrapperConfig) {
			c.Broker.StatusCheck = func() error { return wantErr }
			c.ApprovalWorkflow = wf
			c.ApprovalWorkflow.StatusCheck = func() error { return wantApprovalErr }
		})
	if err := wrapper.config.Broker.StatusCheck(); !errors.Is(err, wantErr) {
		t.Fatalf("caller-supplied broker StatusCheck overwritten: %v", err)
	}
	if err := wrapper.config.ApprovalWorkflow.StatusCheck(); !errors.Is(err, wantApprovalErr) {
		t.Fatalf("caller-supplied approval StatusCheck overwritten: %v", err)
	}
}

type p4dErrReader struct{}

func (p4dErrReader) Read([]byte) (int, error) { return 0, errors.New("read failure") }

// P4-D (adversarial final P1): a stale generated status token must not make
// the compiled config unloadable; the gate starts, denies consequential calls
// (AT-E009), and recovers when a fresh token is pushed.
func TestP4DCompiledStaleStatusLoadsAndFailsClosed(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	priv, err := os.ReadFile(filepath.Join(out, "signer.pem"))
	if err != nil {
		t.Fatal(err)
	}
	privKey, err := ParsePrivatePEM(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := PublicPEMFromPrivate(privKey)
	if err != nil {
		t.Fatal(err)
	}
	compileSigner, err := NewDevSigner(priv, pubPEM, "dev_signer")
	if err != nil {
		t.Fatal(err)
	}
	now := int(time.Now().Unix())
	stale, err := BuildStatusToken(DefaultStatusListURI, []int{StatusValid, StatusValid},
		compileSigner, now-1000, now+600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "status.token"), []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}

	w, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatalf("stale compiled status token made config unloadable: %v", err)
	}
	if w.currentStatusLookup() != nil {
		t.Fatal("stale startup token installed a live lookup")
	}
	if rendered := string(w.metrics.Render()); !strings.Contains(rendered, "agentid_verification_failures_total 1") {
		t.Fatalf("stale startup token did not record a verification failure: %s", rendered)
	}
	// A pure read is still allowed by the explicit read policy when the live
	// lookup is absent.
	if resp := callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "t1"}); AsMap(resp["error"]) != nil {
		t.Fatalf("pure read denied under stale startup token: %v", resp["error"])
	}
	// A consequential (side_effect) call is denied because status is stale.
	resp := callTool(t, w, "purchase_ads", map[string]any{
		"account": "acme", "amount": 100, "currency": "USD"})
	if AsMap(resp["error"]) == nil {
		t.Fatal("consequential call allowed with a stale startup status token")
	}
	if reason := lastReceiptReason(t, w); !strings.Contains(reason, ChainErrStatusUnavailable) {
		t.Fatalf("stale-status denial does not name %s: %s", ChainErrStatusUnavailable, reason)
	}

	fresh, err := BuildStatusToken(DefaultStatusListURI, []int{StatusValid, StatusValid},
		compileSigner, now, now+600, 300, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.IngestStatusPush(fresh); err != nil {
		t.Fatalf("fresh push after stale startup refused: %v", err)
	}
	if w.currentStatusLookup() == nil || !w.statusVersionSet || w.statusVersion != 2 {
		t.Fatalf("fresh push did not install the live lookup/version pin (lookup=%v set=%v version=%d)",
			w.currentStatusLookup() != nil, w.statusVersionSet, w.statusVersion)
	}
	if resp := callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "t1"}); AsMap(resp["error"]) != nil {
		t.Fatalf("call still denied after fresh status push: %v", resp["error"])
	}
	// The side_effect call is no longer denied for status (it now fails on
	// the profile's approval requirement, if any).
	resp = callTool(t, w, "purchase_ads", map[string]any{
		"account": "acme", "amount": 100, "currency": "USD"})
	if reason := lastReceiptReason(t, w); strings.Contains(reason, ChainErrStatusUnavailable) {
		t.Fatalf("status still unavailable after fresh push: reason=%s resp=%v", reason, resp)
	}
}

// P4-D (adversarial final P3): the push response reports the accepted
// request's version/digest, even if the wrapper's serving pin changes later.
func TestP4DStatusPushResponseUsesAcceptedVersion(t *testing.T) {
	statusSigner, _ := newSigner(t, "p4d_resp_status")
	now := int(time.Now().Unix())
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 1)
	wrapper, _ := p4dStatusWrapper(t, v1, statusSigner, "https://example.invalid/status")
	wrapper.SetAuthToken("push-token")
	v2 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusRevoked}, now, 2)
	if err := wrapper.RefreshStatus(v2, statusSigner.PublicKeys(), 300); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/status/push", strings.NewReader("accepted-token"))
	handleStatusPushWith(rec, req, func(token string) (uint64, string, error) {
		return 7, "accepted-digest", nil
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != float64(7) || doc["digest"] != "accepted-digest" {
		t.Fatalf("response did not report accepted request version/digest: %v", doc)
	}
	if wrapper.statusVersion != 2 {
		t.Fatalf("test setup: serving pin changed unexpectedly: %d", wrapper.statusVersion)
	}
}

// P4-D (adversarial final P3): a body read error maps to 400, not 413.
func TestP4DStatusPushReadError400(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/status/push", p4dErrReader{})
	rec := httptest.NewRecorder()
	handleStatusPushWith(rec, req, func(string) (uint64, string, error) {
		t.Fatal("accept called on unreadable body")
		return 0, "", nil
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "status push body unreadable") {
		t.Fatalf("read error response = %d body=%s", rec.Code, rec.Body.String())
	}
}

// P4-D (adversarial final P3): token without keys is a hard config error;
// a stale token records a verification failure while still loading.
func TestP4DStatusTokenWithoutKeysFailsAndStaleTokenRecordsMetric(t *testing.T) {
	cfg, _ := p4cWriteConfig(t)
	signer, _ := newSigner(t, "p4d_metric_status")
	now := int(time.Now().Unix())
	stale, err := BuildStatusToken(DefaultStatusListURI, []int{StatusValid, StatusValid}, signer, now-1000, now+600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	cfg.StatusToken = stale
	cfg.StatusKeys = nil
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "without signing keys") {
		t.Fatalf("status token without keys accepted: %v", err)
	}

	cfg2, _ := p4cWriteConfig(t)
	cfg2.StatusToken = stale
	cfg2.StatusKeys = signer.PublicKeys()
	cfg2.Profile = mcpTestProfile()
	w, err := NewMCPWrapper(cfg2)
	if err != nil {
		t.Fatalf("stale startup token made NewMCPWrapper fail: %v", err)
	}
	if rendered := string(w.metrics.Render()); !strings.Contains(rendered, "agentid_verification_failures_total 1") {
		t.Fatalf("stale startup did not increment verification failures: %s", rendered)
	}
}

// P4-D (adversarial final P3): a non-object status_list is rejected at load,
// and malformed uri/idx types are rejected by the shared status-ref reader.
func TestP4DDelegationStatusRefValidation(t *testing.T) {
	base := func(statusList any) map[string]any {
		return map[string]any{
			"id": "dlg_x", "chain_depth": 1, "issued_at": "2030-01-01T00:00:00Z",
			"expires_at": "2031-01-01T00:00:00Z", "status_list": statusList,
		}
	}
	if _, err := DelegationFromMap(base("not-an-object")); err == nil ||
		!strings.Contains(err.Error(), "status_list must be an object") {
		t.Fatalf("non-object status_list accepted: %v", err)
	}
	for _, bad := range []map[string]any{
		{"uri": DefaultStatusListURI, "idx": -1},
		{"uri": DefaultStatusListURI, "idx": "zero"},
		{"uri": DefaultStatusListURI, "idx": 1.5},
		{"uri": 42, "idx": 0},
	} {
		if _, _, err := statusRefFromDelegation(Delegation{StatusList: bad}); err == nil {
			t.Errorf("bad status_list %v accepted", bad)
		}
	}

	// Directly constructed delegation with a malformed status_list fails the
	// chain status check used by broker/approval authority paths.
	cfg, _ := p4cWriteConfig(t)
	cfg.Chain[0].StatusList = map[string]any{"uri": DefaultStatusListURI}
	w, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.checkChainStatus(); err == nil || !strings.Contains(err.Error(), "status_list.idx") {
		t.Fatalf("checkChainStatus accepted a delegation without status_list.idx: %v", err)
	}
}

// P4-D (adversarial final P3): a stale startup status token still recovers from
// an already-present fresh status_file on the first call.
func TestP4DStaleStartupRecoversFromExistingStatusFile(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	priv, err := os.ReadFile(filepath.Join(out, "signer.pem"))
	if err != nil {
		t.Fatal(err)
	}
	privKey, err := ParsePrivatePEM(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := PublicPEMFromPrivate(privKey)
	if err != nil {
		t.Fatal(err)
	}
	compileSigner, err := NewDevSigner(priv, pubPEM, "dev_signer")
	if err != nil {
		t.Fatal(err)
	}
	now := int(time.Now().Unix())
	stale, err := BuildStatusToken(DefaultStatusListURI, []int{StatusValid, StatusValid},
		compileSigner, now-1000, now+600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "status.token"), []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}
	fresh, err := BuildStatusToken(DefaultStatusListURI, []int{StatusValid, StatusValid},
		compileSigner, now, now+600, 300, 2)
	if err != nil {
		t.Fatal(err)
	}
	statusFilePath := filepath.Join(out, "status-file.jwt")
	if err := os.WriteFile(statusFilePath, []byte(fresh), 0o644); err != nil {
		t.Fatal(err)
	}
	doc := readMCPJSON(t, out)
	doc["status_file"] = statusFilePath
	delete(doc, "config_digest_pin") // P8: post-compile wiring invalidates the stamp; operator re-pins via compile
	writeMCPJSON(t, out, doc)

	w, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatalf("load with stale token + fresh status_file failed: %v", err)
	}
	if w.currentStatusLookup() != nil {
		t.Fatal("stale startup token installed a lookup before the first call")
	}
	if resp := callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "t1"}); AsMap(resp["error"]) != nil {
		t.Fatalf("first call did not recover from existing status_file: %v", resp["error"])
	}
	if w.currentStatusLookup() == nil || w.statusVersion != 2 {
		t.Fatalf("status_file recovery failed: lookup=%v version=%d",
			w.currentStatusLookup() != nil, w.statusVersion)
	}
}
