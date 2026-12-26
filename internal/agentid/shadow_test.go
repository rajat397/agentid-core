package agentid

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
)

func shadowTestWrapper(t *testing.T) (*MCPWrapper, *int64) {
	t.Helper()
	wrapper, calls, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.config.Mode = OperatorModeShadow
	wrapper.config.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	wrapper.config.Profile.RequireApprovalForSideEffect = false
	return wrapper, calls
}

func shadowVerdict(t *testing.T, response map[string]any) map[string]any {
	t.Helper()
	verdict := AsMap(AsMap(AsMap(response["result"])["_meta"])["agentid_shadow"])
	if verdict == nil {
		t.Fatalf("shadow response has no agentid_shadow annotation: %+v", response)
	}
	return verdict
}

func TestShadowModeForwardsDeniedCallOverHTTP(t *testing.T) {
	wrapper, calls := shadowTestWrapper(t)
	response := callRPC(wrapper, 1, map[string]any{
		"amount": 5000, "currency": "USD", "account": "acct_1",
	})
	if AsMap(response["error"]) != nil {
		t.Fatalf("shadow mode must not deny: %+v", response)
	}
	if atomic.LoadInt64(calls) != 1 {
		t.Fatal("shadowed call did not reach downstream")
	}
	verdict := shadowVerdict(t, response)
	if stringField(verdict, "verdict") != "deny" {
		t.Fatalf("expected deny verdict, got %+v", verdict)
	}
	if stringField(verdict, "receipt_id") == "" {
		t.Fatalf("shadow denial is missing its receipt id: %+v", verdict)
	}
}

func TestShadowModeCountsShadowVerdictsSeparately(t *testing.T) {
	wrapper, _ := shadowTestWrapper(t)
	wrapper.metrics = NewMetrics()
	denied := callRPC(wrapper, 3, map[string]any{
		"amount": 5000, "currency": "USD", "account": "acct_1",
	})
	if AsMap(denied["error"]) != nil {
		t.Fatalf("shadow mode must not deny: %+v", denied)
	}
	allowed := callRPC(wrapper, 4, map[string]any{
		"amount": 100, "currency": "USD", "account": "acct_1",
	})
	if AsMap(allowed["error"]) != nil {
		t.Fatalf("shadow allow failed: %+v", allowed)
	}
	rendered := string(wrapper.metrics.Render())
	if !strings.Contains(rendered, `agentid_decisions_total{outcome="shadow_deny"} 1`) {
		t.Fatalf("shadow deny not counted separately: %s", rendered)
	}
	if !strings.Contains(rendered, `agentid_decisions_total{outcome="shadow_allow"} 1`) {
		t.Fatalf("shadow allow not counted separately: %s", rendered)
	}
	if strings.Contains(rendered, `agentid_decisions_total{outcome="deny"}`) ||
		strings.Contains(rendered, `agentid_decisions_total{outcome="allow"}`) {
		t.Fatalf("shadow verdicts leaked into enforce counters: %s", rendered)
	}
}

func TestShadowModeStillBlocksUnverdictableError(t *testing.T) {
	wrapper, _ := shadowTestWrapper(t)
	wrapper.config.Mode = OperatorModeShadow
	wrapper.config.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	wrapper.config.Profile.RequireApprovalForSideEffect = false
	proxy := NewMCPProxy(wrapper)
	forward, response := proxy.ProcessClient(context.Background(), []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`))
	if forward {
		t.Fatalf("unknown tool must not be forwarded even in shadow mode: %s", response)
	}
}

func TestShadowModeSurfacesVerdictOnHook(t *testing.T) {
	wrapper := hookTestWrapper(t, false)
	wrapper.config.Mode = OperatorModeShadow
	wrapper.config.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	wrapper.config.Profile.RequireApprovalForSideEffect = false
	adapter := NewClaudeHookAdapter(wrapper)
	decision := adapter.Decide(context.Background(), hookInput(t, "purchase", 5000))
	if !decision.Allow {
		t.Fatal("hook must allow in shadow mode")
	}
	if decision.ShadowVerdict != "deny" {
		t.Fatalf("hook must surface the shadow verdict, got %+v", decision)
	}
	if decision.Reason != "" && !strings.Contains(decision.Reason, "shadow") {
		t.Fatalf("hook reason should mention shadow mode: %+v", decision)
	}
}

func TestShadowModeNeverExecutesDownstreamTwice(t *testing.T) {
	wrapper, calls, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.config.Mode = OperatorModeShadow
	wrapper.config.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	wrapper.config.Profile.RequireApprovalForSideEffect = false
	proxy := NewMCPProxy(wrapper)
	// The line is exactly one JSON value: the strict decoder (P3-R07) refuses
	// the trailing brace the lenient one used to ignore.
	line := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"purchase_ad_credit","arguments":{"amount":5000,"currency":"USD"}}}`)
	forward, response := proxy.ProcessClient(context.Background(), line)
	if forward {
		t.Fatal("proxy forwarded a call HandleRPC already executed: downstream would run twice")
	}
	decoded, err := DecodeJSON(response)
	if err != nil {
		t.Fatal(err)
	}
	if verdict, ok := shadowVerdictOf(AsMap(decoded)); !ok || verdict != "deny" {
		t.Fatalf("client response lacks the shadow deny verdict: %s", response)
	}
	if atomic.LoadInt64(calls) != 1 {
		t.Fatalf("downstream executed %d times, want exactly 1", atomic.LoadInt64(calls))
	}
}

func TestShadowModeCountsOperationalErrorsSeparately(t *testing.T) {
	wrapper, _ := shadowTestWrapper(t)
	wrapper.metrics = NewMetrics()
	t.Setenv("MOCK_ADS_CREDENTIAL", "")
	response := callRPC(wrapper, 5, map[string]any{
		"amount": 100, "currency": "USD", "account": "acct_1",
	})
	if AsMap(response["error"]) == nil {
		t.Fatalf("missing credential should fail: %+v", response)
	}
	rendered := string(wrapper.metrics.Render())
	if !strings.Contains(rendered, `agentid_decisions_total{outcome="shadow_error"} 1`) {
		t.Fatalf("shadow operational error not counted separately: %s", rendered)
	}
	if strings.Contains(rendered, `outcome="deny"`) || strings.Contains(rendered, `outcome="allow"`) {
		t.Fatalf("shadow error leaked into enforce counters: %s", rendered)
	}
}

func TestShadowModeProxyPathCountsExactlyOnce(t *testing.T) {
	wrapper := proxyTestWrapper(t, false)
	wrapper.config.Mode = OperatorModeShadow
	wrapper.config.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	wrapper.config.Profile.RequireApprovalForSideEffect = false
	wrapper.metrics = NewMetrics()
	proxy := NewMCPProxy(wrapper)
	forward, response := proxy.ProcessClient(context.Background(), proxyCall(t, "100.00"))
	if !forward || response != nil {
		t.Fatalf("shadow trial was not forwarded: forward=%v response=%s", forward, response)
	}
	out, err := proxy.ProcessServerResponse([]byte(`{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeJSON(out)
	if err != nil {
		t.Fatal(err)
	}
	if verdict, ok := shadowVerdictOf(AsMap(decoded)); !ok || verdict != "allow" {
		t.Fatalf("server reply lacks the shadow allow verdict: %s", out)
	}
	rendered := string(wrapper.metrics.Render())
	// HandleRPC records the verdict on the way in; the proxy annotates on the
	// way out but must not record a second time.
	if !strings.Contains(rendered, `agentid_decisions_total{outcome="shadow_allow"} 1`) {
		t.Fatalf("proxy path did not count exactly one shadow verdict: %s", rendered)
	}
}

func TestEnforceModeNeverEmitsShadowCounters(t *testing.T) {
	wrapper := proxyTestWrapper(t, false)
	wrapper.metrics = NewMetrics()
	request, err := DecodeJSON(proxyCall(t, "100.00"))
	if err != nil {
		t.Fatal(err)
	}
	_ = wrapper.HandleRPC(context.Background(), AsMap(request))
	rendered := string(wrapper.metrics.Render())
	if strings.Contains(rendered, "shadow_") {
		t.Fatalf("enforce mode emitted shadow counters: %s", rendered)
	}
}

func TestShadowModeHookBlocksOperationalError(t *testing.T) {
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.config.Mode = OperatorModeShadow
	wrapper.config.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	wrapper.config.Profile.RequireApprovalForSideEffect = false
	t.Setenv("MOCK_ADS_CREDENTIAL", "")
	adapter := NewClaudeHookAdapter(wrapper)
	event := map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "s1",
		"tool_name":       "purchase_ad_credit",
		"tool_input":      map[string]any{"amount": 100, "currency": "USD"},
	}
	data, err := CanonicalJSON(event)
	if err != nil {
		t.Fatal(err)
	}
	decision := adapter.Decide(context.Background(), data)
	if decision.Allow {
		t.Fatalf("hook must fail closed on shadow operational error: %+v", decision)
	}
}

func TestShadowModeHookCarriesAllowVerdict(t *testing.T) {
	wrapper := hookTestWrapper(t, false)
	wrapper.config.Mode = OperatorModeShadow
	wrapper.config.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	wrapper.config.Profile.RequireApprovalForSideEffect = false
	adapter := NewClaudeHookAdapter(wrapper)
	decision := adapter.Decide(context.Background(), hookInput(t, "purchase", 100))
	if !decision.Allow {
		t.Fatalf("hook must allow shadow allow-verdict trial: %+v", decision)
	}
	if decision.ShadowVerdict != "allow" {
		t.Fatalf("hook must surface the allow verdict, got %+v", decision)
	}
	if decision.Reason != "" {
		t.Fatalf("allow verdict must not carry a reason, got %+v", decision)
	}
}

func TestShadowModeAnnotatesAllowedCall(t *testing.T) {
	wrapper, calls := shadowTestWrapper(t)
	response := callRPC(wrapper, 1, map[string]any{
		"amount": 100, "currency": "USD", "account": "acct_1",
	})
	if AsMap(response["error"]) != nil {
		t.Fatalf("shadow allow failed: %+v", response)
	}
	if atomic.LoadInt64(calls) != 1 {
		t.Fatal("allowed call did not reach downstream")
	}
	verdict := shadowVerdict(t, response)
	if stringField(verdict, "verdict") != "allow" {
		t.Fatalf("expected allow verdict, got %+v", verdict)
	}
}
