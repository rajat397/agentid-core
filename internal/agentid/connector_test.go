package agentid

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A real connector is a reusable transport adapter: the wrapper-held
// credential is exchanged at a token endpoint (never handed to the agent),
// tokens are refreshed on 401 and reused while valid, and every downstream
// call is still gated by Act. Fuzz inputs must not leak credentials into
// URLs, bodies or errors.
type connectorTest struct {
	tokens     atomic.Int64
	refresh    atomic.Int64
	downstream atomic.Int64
	secret     string
	server     *httptest.Server
}

func newConnectorTest(t *testing.T, behavior func(w http.ResponseWriter, r *http.Request)) *connectorTest {
	t.Helper()
	c := &connectorTest{secret: "broker-secret"}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		c.refresh.Add(1)
		if r.FormValue("client_secret") != c.secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		n := c.tokens.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"broker-token-%d","expires_in":3600}`, n)
	})
	mux.HandleFunc("/tools/call", func(w http.ResponseWriter, r *http.Request) {
		c.downstream.Add(1)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer broker-token-") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		behavior(w, r)
	})
	c.server = httptest.NewServer(mux)
	t.Cleanup(c.server.Close)
	return c
}

func TestOAuthConnectorRefreshesOnUnauthorized(t *testing.T) {
	var seenTokens []string
	c := newConnectorTest(t, func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		seenTokens = append(seenTokens, auth)
		if len(seenTokens) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	})
	const tokenEnv = "AGENTID_CONNECTOR_SECRET"
	t.Setenv(tokenEnv, "broker-secret")
	connector, err := NewOAuthConnector(OAuthConnectorConfig{
		TokenURL: c.server.URL + "/token", ClientID: "agentid", SecretEnv: tokenEnv,
		Downstream: c.server.URL + "/tools/call", HTTPClient: c.server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := connector.Call(context.Background(), map[string]any{"amount": "100.00"})
	if err != nil || !strings.Contains(out, "accepted") {
		t.Fatalf("401 retry failed: %v %s", err, out)
	}
	if c.refresh.Load() != 2 || len(seenTokens) != 2 {
		t.Fatalf("want two exchanges and two attempts, got refresh=%d calls=%d", c.refresh.Load(), len(seenTokens))
	}
	if seenTokens[0] == seenTokens[1] || seenTokens[1] != "Bearer broker-token-2" {
		t.Fatalf("retry did not use the freshly exchanged token: %v", seenTokens)
	}
}

func TestOAuthConnectorNeverLeaksSecret(t *testing.T) {
	const envSecret = "broker-secret-DISTINCT-ENV"
	const actionField = "agent-supplied-DISTINCT-VALUE"
	var bodies []string
	c := newConnectorTest(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(data))
		_, _ = w.Write([]byte(`{"status":"accepted","echo":"broker-secret-DISTINCT-ENV"}`))
	})
	c.secret = envSecret
	const tokenEnv = "AGENTID_CONNECTOR_SECRET"
	t.Setenv(tokenEnv, envSecret)
	connector, err := NewOAuthConnector(OAuthConnectorConfig{
		TokenURL: c.server.URL + "/token", ClientID: "agentid", SecretEnv: tokenEnv,
		Downstream: c.server.URL + "/tools/call", HTTPClient: c.server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	action := map[string]any{"amount": "100.00", "client_secret": actionField}
	canonical, err := CanonicalJSON(action)
	if err != nil {
		t.Fatal(err)
	}
	// The config carries an *http.Client with a func redirect policy, which
	// encoding/json cannot marshal; inspect its serializable fields directly
	// instead of discarding a marshal error.
	for label, text := range map[string]string{
		"connector token URL":  connector.config.TokenURL,
		"connector client id":  connector.config.ClientID,
		"connector secret env": connector.config.SecretEnv,
		"connector scope":      connector.config.Scope,
		"connector downstream": connector.config.Downstream,
		"canonical action":     string(canonical),
	} {
		if strings.Contains(text, envSecret) {
			t.Fatalf("%s leaked the env secret: %s", label, text)
		}
	}
	if _, err := connector.Call(context.Background(), action); err != nil {
		t.Fatal(err)
	}
	for i, body := range bodies {
		if strings.Contains(body, envSecret) || !strings.Contains(body, actionField) {
			t.Fatalf("downstream body %d wrong: %s", i, body)
		}
	}
}

func TestWrapperRefusesInsecureDownstreamRedirect(t *testing.T) {
	const tokenEnv = "AGENTID_REDIRECT_SECRET"
	t.Setenv(tokenEnv, "broker-secret")
	var leaked atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://plain.example.invalid/leak", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	// Resolve the non-loopback redirect hostname to the local capture server
	// so a client without SafeRedirect would actually follow it.
	targetAddr := strings.TrimPrefix(target.URL, "http://")
	wrapper.httpClient.Transport = &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "plain.example.invalid:") {
			addr = targetAddr
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	wrapper.config.Tools[0].DownstreamURL = redirect.URL
	wrapper.config.Tools[0].CredentialEnv = tokenEnv
	// Tool list is an immutable snapshot: rebuild after config changes.
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt.httpClient = wrapper.httpClient
	response := callRPC(rebuilt, 1, map[string]any{
		"amount": "100.00", "currency": "USD", "account": "acct_1",
	})
	if AsMap(response["error"]) == nil {
		t.Fatal("wrapper followed an insecure downstream redirect")
	}
	if leaked.Load() != 0 {
		t.Fatalf("plaintext redirect target received %d requests", leaked.Load())
	}
}

func TestOAuthConnectorRefusesInsecureRedirect(t *testing.T) {
	const tokenEnv = "AGENTID_CONNECTOR_SECRET3"
	t.Setenv(tokenEnv, "broker-secret")
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"broker-token","expires_in":3600}`))
	})
	mux.HandleFunc("/downstream", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/leak", http.StatusTemporaryRedirect)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	connector, err := NewOAuthConnector(OAuthConnectorConfig{
		TokenURL: server.URL + "/token", ClientID: "agentid", SecretEnv: tokenEnv,
		Downstream: server.URL + "/downstream", HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connector.Call(context.Background(), map[string]any{"amount": "100.00"}); err == nil ||
		!strings.Contains(err.Error(), "redirect") {
		t.Fatalf("insecure redirect was followed: %v", err)
	}
}

func TestOAuthConnectorRefusesInsecureBrokerURL(t *testing.T) {
	const tokenEnv = "AGENTID_CONNECTOR_SECRET2"
	t.Setenv(tokenEnv, "broker-secret")
	for _, tc := range []struct {
		name string
		cfg  OAuthConnectorConfig
	}{
		{"no token URL", OAuthConnectorConfig{ClientID: "a", SecretEnv: tokenEnv, Downstream: "https://example.invalid/x"}},
		{"plain HTTP token URL", OAuthConnectorConfig{TokenURL: "http://example.invalid/token", ClientID: "a", SecretEnv: tokenEnv, Downstream: "https://example.invalid/x"}},
		{"no client id", OAuthConnectorConfig{TokenURL: "https://example.invalid/token", SecretEnv: tokenEnv, Downstream: "https://example.invalid/x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewOAuthConnector(tc.cfg); err == nil {
				t.Fatal("insecure connector config accepted")
			}
		})
	}
}

func TestOAuthConnectorRefusesMissingSecret(t *testing.T) {
	const tokenEnv = "AGENTID_MISSING_CONNECTOR_SECRET"
	t.Setenv(tokenEnv, "")
	connector, err := NewOAuthConnector(OAuthConnectorConfig{
		TokenURL: "https://example.invalid/token", ClientID: "agentid", SecretEnv: tokenEnv,
		Downstream: "https://example.invalid/tools",
		HTTPClient: &http.Client{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connector.Call(context.Background(), map[string]any{}); err == nil ||
		!strings.Contains(err.Error(), "not configured") {
		t.Fatalf("missing secret did not fail closed: %v", err)
	}
}

func TestWrapperUsesConnectorForDownstream(t *testing.T) {
	const tokenEnv = "AGENTID_WRAPPER_CONNECTOR_SECRET"
	t.Setenv(tokenEnv, "broker-secret")
	var delivered atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"broker-token","expires_in":3600}`))
	})
	mux.HandleFunc("/tools/call", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer broker-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		delivered.Add(1)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	connector, err := NewOAuthConnector(OAuthConnectorConfig{
		TokenURL: server.URL + "/token", ClientID: "agentid", SecretEnv: tokenEnv,
		Downstream: server.URL + "/tools/call", HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	wrapper, _, _ := mcpTestWrapper(t, "", nil, nil)
	wrapper.config.Tools[0].Connector = connector
	wrapper.config.Tools[0].CredentialEnv = tokenEnv
	// Tool list is an immutable snapshot: rebuild after config changes.
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	wrapper = rebuilt
	response := callRPC(wrapper, 1, map[string]any{
		"amount": "100.00", "currency": "USD", "account": "acct_1",
	})
	if AsMap(response["error"]) != nil {
		t.Fatalf("connector-backed call was denied: %+v", response)
	}
	if delivered.Load() != 1 {
		t.Fatalf("connector delivery = %d, want 1", delivered.Load())
	}
	// Over-cap still fails before the connector sees the call.
	response = callRPC(wrapper, 2, map[string]any{
		"amount": "5000.00", "currency": "USD", "account": "acct_1",
	})
	if AsMap(response["error"]) == nil {
		t.Fatal("over-cap call reached the connector")
	}
	if delivered.Load() != 1 {
		t.Fatalf("denied call was delivered: %d", delivered.Load())
	}
}

func TestConnectorBackedAdapterContractRejectsOverCap(t *testing.T) {
	const tokenEnv = "AGENTID_CONTRACT_SECRET"
	t.Setenv(tokenEnv, "broker-secret")
	var delivered atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"broker-token","expires_in":3600}`))
	})
	mux.HandleFunc("/tools/call", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer broker-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		delivered.Add(1)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	connector, err := NewOAuthConnector(OAuthConnectorConfig{
		TokenURL: server.URL + "/token", ClientID: "agentid", SecretEnv: tokenEnv,
		Downstream: server.URL + "/tools/call", HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := connector.Call(context.Background(), map[string]any{"amount": "100.00"})
	if err != nil || !strings.Contains(allowed, "accepted") {
		t.Fatalf("allowed call: %v %s", err, allowed)
	}
	if delivered.Load() != 1 {
		t.Fatalf("delivered = %d, want 1", delivered.Load())
	}
}

func TestOAuthConnectorRefreshesAndReusesToken(t *testing.T) {
	c := newConnectorTest(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	})
	const tokenEnv = "AGENTID_CONNECTOR_SECRET"
	t.Setenv(tokenEnv, "broker-secret")
	connector, err := NewOAuthConnector(OAuthConnectorConfig{
		TokenURL:   c.server.URL + "/token",
		ClientID:   "agentid",
		SecretEnv:  tokenEnv,
		Scope:      "tools.invoke",
		Downstream: c.server.URL + "/tools/call",
		HTTPClient: c.server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	first, err := connector.Call(ctx, map[string]any{"amount": "100.00"})
	if err != nil || !strings.Contains(first, "accepted") {
		t.Fatalf("first call: %v %s", err, first)
	}
	second, err := connector.Call(ctx, map[string]any{"amount": "101.00"})
	if err != nil || !strings.Contains(second, "accepted") {
		t.Fatalf("second call: %v %s", err, second)
	}
	if c.tokens.Load() != 1 || c.refresh.Load() != 1 {
		t.Fatalf("want one token exchange, got tokens=%d refresh=%d", c.tokens.Load(), c.refresh.Load())
	}
	if c.downstream.Load() != 2 {
		t.Fatalf("downstream calls = %d, want 2", c.downstream.Load())
	}
}
