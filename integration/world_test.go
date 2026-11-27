package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rajat397/agentid-core/attest"
	"github.com/rajat397/agentid-core/internal/agentid"
)

type World struct {
	t               *testing.T
	signer          *agentid.DevSigner
	rootPub         []byte
	delegation      agentid.Delegation
	profile         agentid.Profile
	statusToken     string
	statusKeys      map[string]string
	statuses        []int
	wrapper         *agentid.MCPWrapper
	adsCalls        *int64
	scimActive      *atomic.Bool
	scimClient      agentid.SCIMClient
	evidenceSpans   []map[string]any
	spanTraceID     string
	intent          agentid.IntentCompilation
	workflow        *agentid.ApprovalWorkflow
	pendingWrapper  *agentid.MCPWrapper
	ledger          *agentid.Ledger
}

func NewWorld(t *testing.T) *World {
	t.Helper()
	credential := "integration-mock-credential"
	t.Setenv("MOCK_ADS_CREDENTIAL", credential)

	var adsCalls int64
	ads := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&adsCalls, 1)
		if r.Header.Get("Authorization") != "Bearer "+credential {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"order_id": "integration_order", "status": "accepted"})
	}))
	t.Cleanup(ads.Close)

	active := atomic.Bool{}
	active.Store(true)
	scim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/scim+json")
		state := active.Load()
		json.NewEncoder(w).Encode(map[string]any{
			"totalResults": 1,
			"Resources": []any{map[string]any{
				"id": "usr_8842", "userName": "alice@example.com", "active": state,
				"groups": []any{map[string]any{"value": "agents", "display": "agents"}},
			}},
		})
	}))
	t.Cleanup(scim.Close)

	privatePEM, publicPEM, err := agentid.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := agentid.NewDevSigner(privatePEM, publicPEM, "integration_key")
	if err != nil {
		t.Fatal(err)
	}
	subject := map[string]any{"type": "human", "id": "usr_8842"}
	idx := 0
	delegation, err := agentid.CreateDelegation(nil, subject, "marketing-agent", map[string]any{
		"permissions": []any{map[string]any{
			"action": "ad.credit.purchase", "system": "meta-ads"}},
		"max_amount": map[string]any{"value": "2000.00", "currency": "USD"},
	}, "2030-01-01T00:00:00Z", agentid.DelegationOptions{
		Signer: signer, StatusIdx: &idx,
		Attestor: attest.DevAttestor{
			SPIFFEID:  "spiffe://example.trust/agent/marketing-agent",
			PublicKey: publicPEM,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	profile := agentid.ExampleProfile()
	trace, err := agentid.NewTraceContext()
	if err != nil {
		t.Fatal(err)
	}
	statuses := []int{0x00}
	now := int(time.Now().Unix())
	token, err := agentid.BuildStatusToken("https://example.invalid/status", statuses,
		signer, now, now+300, 300)
	if err != nil {
		t.Fatal(err)
	}
	mapping := agentid.ToolMapping{
		Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
		ResourceType: "ad_credit_account",
		AllowedArgs:  []string{"amount", "currency", "personal_data_refs"},
		Stage:        agentid.StageSideEffect, Provenance: agentid.ProvenanceTrusted,
		DownstreamURL: ads.URL, CredentialEnv: "MOCK_ADS_CREDENTIAL",
	}
	workflow := agentid.NewApprovalWorkflow()
	wrapper, err := agentid.NewMCPWrapper(agentid.MCPWrapperConfig{
		Tools: []agentid.ToolMapping{mapping}, Chain: []agentid.Delegation{delegation},
		Profile: profile, RootKeyPEM: publicPEM, Signer: signer,
		Fleet: "integration", StatusToken: token, StatusKeys: signer.PublicKeys(),
		Trace: &trace, ApprovalWorkflow: workflow,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &World{
		t: t, signer: signer, rootPub: publicPEM, delegation: delegation,
		profile: profile, statusToken: token, statusKeys: signer.PublicKeys(),
		statuses: statuses, wrapper: wrapper, adsCalls: &adsCalls,
		scimActive: &active, scimClient: agentid.SCIMClient{BaseURL: scim.URL},
		ledger: wrapper.Ledger(), workflow: workflow,
	}
}

func (w *World) callTool(amount string) map[string]any {
	w.t.Helper()
	value, err := agentid.DecodeJSON(agentid.MCPRequestJSON(1, "purchase_ad_credit",
		map[string]any{"amount": amount, "currency": "USD",
			"personal_data_refs": []any{"cust_4471"}}))
	if err != nil {
		w.t.Fatal(err)
	}
	return w.wrapper.HandleRPC(context.Background(), agentid.AsMap(value))
}

func (w *World) expectAllowed(response map[string]any) {
	w.t.Helper()
	if agentid.AsMap(response["error"]) != nil {
		w.t.Fatalf("expected allow, got %+v", response)
	}
}

func (w *World) expectDenied(response map[string]any) {
	w.t.Helper()
	errObject := agentid.AsMap(response["error"])
	if errObject == nil || agentid.IntValue(errObject["code"]) != -32000 {
		w.t.Fatalf("expected deny, got %+v", response)
	}
}

func (w *World) Deprovision() {
	w.t.Helper()
	users, err := w.scimClient.FetchUsers(context.Background())
	if err != nil {
		w.t.Fatal(err)
	}
	previous := map[string]bool{"usr_8842": true}
	revoked, _ := agentid.SCIMRevocations(users, "agents", previous)
	for range revoked {
		w.statuses = []int{agentid.StatusRevoked}
	}
}

func (w *World) PublishStatusToken() {
	w.t.Helper()
	now := int(time.Now().Unix())
	token, err := agentid.BuildStatusToken("https://example.invalid/status", w.statuses,
		w.signer, now, now+300, 300)
	if err != nil {
		w.t.Fatal(err)
	}
	w.statusToken = token
}

func (w *World) AssertStatus(expected int) {
	w.t.Helper()
	status, err := agentid.CheckStatusAtIssuedTime(w.statusToken, 0,
		w.statusKeys, w.profile.MaxStatusAge)
	if err != nil {
		w.t.Fatal(err)
	}
	if status != expected {
		w.t.Fatalf("status = 0x%02x, want 0x%02x", status, expected)
	}
}

func (w *World) RefreshWrapper() {
	w.t.Helper()
	w.PublishStatusToken()
	if err := w.wrapper.RefreshStatus(w.statusToken, w.statusKeys, w.profile.MaxStatusAge); err != nil {
		w.t.Fatal(err)
	}
}

func AsMapValue(value any) map[string]any {
	if m, ok := value.(map[string]any); ok {
		return m
	}
	return nil
}

func (w *World) EvidenceSpans() {
	w.t.Helper()
	receipt := w.ledger.Receipts[0]
	trace := agentid.TraceContext{
		TraceID: agentid.StringValue(receipt.Decision["trace_id"]),
		SpanID:  agentid.StringValue(receipt.Decision["span_id"]),
	}
	w.spanTraceID = trace.TraceID
	w.evidenceSpans = agentid.BuildEvidenceSpans(receipt, w.delegation, trace, false)
}

func mismatchStrings(mismatches []agentid.Mismatch) []string {
	out := []string{}
	for _, mismatch := range mismatches {
		out = append(out, mismatch.Type+":"+mismatch.Detail)
	}
	return out
}

func (w *World) SpanProblems() []string {
	w.t.Helper()
	return mismatchStrings(agentid.ReconcileEvidenceSpans(w.evidenceSpans, w.ledger))
}

func spanSetJSON(spans []map[string]any) string {
	data, _ := json.Marshal(spans)
	return string(data)
}

func (w *World) SpanProblemsFor(spans []map[string]any) []string {
	w.t.Helper()
	return mismatchStrings(agentid.ReconcileEvidenceSpans(spans, w.ledger))
}

func (w *World) TypedCall(args map[string]any, typeProfile map[string]any) map[string]any {
	w.t.Helper()
	privatePEM, publicPEM, err := agentid.GenerateKeyPair()
	if err != nil {
		w.t.Fatal(err)
	}
	signer, err := agentid.NewDevSigner(privatePEM, publicPEM, "typed_key")
	if err != nil {
		w.t.Fatal(err)
	}
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "typed.action", "system": "typed"}},
	}
	if _, ok := args["rows"]; ok {
		constraints["predicates"] = []any{map[string]any{
			"type": "max", "path": "/attributes/rows", "value": "100",
		}}
	}
	if _, ok := args["priority"]; ok {
		constraints["predicates"] = []any{map[string]any{
			"type": "in", "path": "/attributes/priority", "values": []any{"low", "high"},
		}}
	}
	delegation, err := agentid.CreateDelegation(nil,
		map[string]any{"type": "human", "id": "usr"}, "typed-agent", constraints,
		"2030-01-01T00:00:00Z", agentid.DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		w.t.Fatal(err)
	}
	document := agentid.ExampleProfile().Document()
	document["type_profile"] = typeProfile
	profile, err := agentid.ProfileFromMap(document)
	if err != nil {
		w.t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	w.t.Cleanup(server.Close)
	w.t.Setenv("TYPED_CREDENTIAL", "typed-secret")
	mapping := agentid.ToolMapping{
		Name: "typed.tool", Action: "typed.action", System: "typed",
		AllowedArgs:   []string{"rows", "priority"},
		DownstreamURL: server.URL, CredentialEnv: "TYPED_CREDENTIAL",
	}
	wrapper, err := agentid.NewMCPWrapper(agentid.MCPWrapperConfig{
		Tools: []agentid.ToolMapping{mapping}, Chain: []agentid.Delegation{delegation},
		Profile: profile, RootKeyPEM: publicPEM, Signer: signer,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	request, _ := agentid.DecodeJSON(agentid.MCPRequestJSON(1, "typed.tool", args))
	return wrapper.HandleRPC(context.Background(), agentid.AsMap(request))
}

func (w *World) callWithDelegation(delegation agentid.Delegation,
	pub []byte, signer agentid.Signer) map[string]any {
	w.t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	w.t.Cleanup(server.Close)
	w.t.Setenv("INTENT_CREDENTIAL", "intent-secret")
	mapping := agentid.ToolMapping{
		Name: "intent.tool", Action: "ad.credit.purchase", System: "meta-ads",
		ResourceType:  "ad_credit_account",
		AllowedArgs:   []string{"amount", "currency", "region"},
		DownstreamURL: server.URL, CredentialEnv: "INTENT_CREDENTIAL",
	}
	wrapper, err := agentid.NewMCPWrapper(agentid.MCPWrapperConfig{
		Tools: []agentid.ToolMapping{mapping}, Chain: []agentid.Delegation{delegation},
		Profile: w.profile, RootKeyPEM: pub, Signer: signer,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	request, _ := agentid.DecodeJSON(agentid.MCPRequestJSON(1, "intent.tool", map[string]any{
		"amount": "100.00", "currency": "USD", "region": "eu",
	}))
	return wrapper.HandleRPC(context.Background(), agentid.AsMap(request))
}

func (w *World) CompileIntent(text string) map[string]any {
	w.t.Helper()
	w.intent = agentid.CompileIntent(text)
	return w.intent.ToMap()
}

func (w *World) ActivateIntent(candidate map[string]any) map[string]any {
	w.t.Helper()
	return w.callWithDelegation(w.intent.Draft, w.rootPub, w.signer)
}

func (w *World) CompilerUnmatched(candidate map[string]any) []any {
	w.t.Helper()
	if items, ok := candidate["unmatched"].([]any); ok {
		return items
	}
	return nil
}

func CompilerDigest(candidate map[string]any) string {
	if digest, ok := candidate["digest"].(string); ok {
		return digest
	}
	return ""
}

func (w *World) ActivateIntentWithReview(candidate map[string]any) map[string]any {
	w.t.Helper()
	reviewer, reviewerPub, err := agentid.GenerateKeyPair()
	if err != nil {
		w.t.Fatal(err)
	}
	reviewSigner, err := agentid.NewDevSigner(reviewer, reviewerPub, "reviewer_key")
	if err != nil {
		w.t.Fatal(err)
	}
	approval, err := agentid.SignApproval(map[string]any{
		"id": "apr_intent", "approver": "human@rp", "nonce": "intent-1",
		"approves_compilation_digest": w.intent.Digest,
	}, reviewSigner)
	if err != nil {
		w.t.Fatal(err)
	}
	active, err := agentid.ActivateIntent(w.intent, approval, w.signer)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.callWithDelegation(active, w.rootPub, w.signer)
}

func (w *World) thresholdWrapper() *agentid.MCPWrapper {
	w.t.Helper()
	if w.pendingWrapper != nil {
		return w.pendingWrapper
	}
	privatePEM, publicPEM, err := agentid.GenerateKeyPair()
	if err != nil {
		w.t.Fatal(err)
	}
	signer, err := agentid.NewDevSigner(privatePEM, publicPEM, "threshold_key")
	if err != nil {
		w.t.Fatal(err)
	}
	delegation, err := agentid.CreateDelegation(nil,
		map[string]any{"type": "human", "id": "usr"}, "marketing-agent", map[string]any{
			"permissions": []any{map[string]any{
				"action": "ad.credit.purchase", "system": "meta-ads"}},
			"max_amount":                    map[string]any{"value": "2000.00", "currency": "USD"},
			"requires_human_approval_above": map[string]any{"value": "500.00", "currency": "USD"},
		}, "2030-01-01T00:00:00Z",
		agentid.DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		w.t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	w.t.Cleanup(server.Close)
	w.t.Setenv("THRESHOLD_CREDENTIAL", "threshold-secret")
	mapping := agentid.ToolMapping{
		Name: "threshold.tool", Action: "ad.credit.purchase", System: "meta-ads",
		ResourceType:  "ad_credit_account",
		AllowedArgs:   []string{"amount", "currency", "approval_request_id"},
		DownstreamURL: server.URL, CredentialEnv: "THRESHOLD_CREDENTIAL",
	}
	wrapper, err := agentid.NewMCPWrapper(agentid.MCPWrapperConfig{
		Tools: []agentid.ToolMapping{mapping}, Chain: []agentid.Delegation{delegation},
		Profile: w.profile, RootKeyPEM: publicPEM, Signer: signer,
		ApprovalWorkflow: w.workflow,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	w.pendingWrapper = wrapper
	return wrapper
}

func (w *World) RequestOverThreshold() map[string]any {
	w.t.Helper()
	request, _ := agentid.DecodeJSON(agentid.MCPRequestJSON(1, "threshold.tool",
		map[string]any{"amount": "1000.00", "currency": "USD"}))
	return w.thresholdWrapper().HandleRPC(context.Background(), agentid.AsMap(request))
}

func (w *World) ReviewPending(approve bool) map[string]any {
	w.t.Helper()
	pending := w.workflow.List("pending")
	if len(pending) == 0 {
		w.t.Fatal("no pending approval request")
	}
	reviewer, reviewerPub, err := agentid.GenerateKeyPair()
	if err != nil {
		w.t.Fatal(err)
	}
	signer, err := agentid.NewDevSigner(reviewer, reviewerPub, "reviewer_signer")
	if err != nil {
		w.t.Fatal(err)
	}
	request, err := w.workflow.Review(pending[0].ID, approve, signer, "reviewed")
	if err != nil {
		w.t.Fatal(err)
	}
	return request.ToMap()
}

func (w *World) RetryWithApproval(denied map[string]any) map[string]any {
	w.t.Helper()
	requestID := w.ApprovalRequestID(denied)
	request, _ := agentid.DecodeJSON(agentid.MCPRequestJSON(2, "threshold.tool",
		map[string]any{"amount": "1000.00", "currency": "USD",
			"approval_request_id": requestID}))
	return w.thresholdWrapper().HandleRPC(context.Background(), agentid.AsMap(request))
}

func (w *World) ApprovalRequestID(response map[string]any) string {
	w.t.Helper()
	errorObject := AsMapValue(response["error"])
	return agentid.StringValue(AsMapValue(errorObject["data"])["approval_request_id"])
}

func (w *World) RequestStatus(record map[string]any) string {
	w.t.Helper()
	return agentid.StringValue(record["status"])
}
